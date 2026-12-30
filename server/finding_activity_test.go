package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

type mockVerifierStep struct {
	id, name, input, text string
}

type mockVerifierLLM struct {
	mu          sync.Mutex
	steps       []mockVerifierStep
	calls       int
	requests    []llm.CompletionRequest
	toolResults []string
}

func (m *mockVerifierLLM) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	m.mu.Lock()
	idx := m.calls
	m.calls++
	m.requests = append(m.requests, req)
	for _, msg := range req.Messages {
		for _, blk := range msg.Content {
			if blk.Type == llm.BlockToolResult {
				for _, inner := range blk.Content {
					if inner.Type == llm.BlockText && inner.Text != "" {
						m.toolResults = append(m.toolResults, inner.Text)
					}
				}
			}
		}
	}
	var step mockVerifierStep
	if idx < len(m.steps) {
		step = m.steps[idx]
	} else {
		step = mockVerifierStep{text: "done"}
	}
	m.mu.Unlock()
	if step.name != "" {
		return llm.Message{
			Role: llm.RoleAssistant,
			Content: []llm.ContentBlock{{
				Type:  llm.BlockToolUse,
				ID:    step.id,
				Name:  step.name,
				Input: json.RawMessage(step.input),
			}},
		}, "tool_use", llm.Usage{}, nil
	}
	return llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{{Type: llm.BlockText, Text: step.text}},
	}, "end_turn", llm.Usage{}, nil
}

func (m *mockVerifierLLM) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		msg, stop, _, err := m.Complete(ctx, req)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		for _, blk := range msg.Content {
			switch blk.Type {
			case llm.BlockToolUse:
				if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: blk.ID, ToolName: blk.Name}, nil) {
					return
				}
				if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(blk.Input)}, nil) {
					return
				}
			case llm.BlockText:
				if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: blk.Text}, nil) {
					return
				}
			}
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop}, nil)
	}
}

func TestFindingActivityPreviewCapsAndUTF8PagedReadDetail(t *testing.T) {
	longInput := strings.Repeat("入参", 900) // 1800 runes > 1536
	// Construct a UTF-8 body where our target marker crosses the 8,192-byte chunk boundary.
	prefix := strings.Repeat("测", 2728) // 2728 * 3 = 8184 bytes
	rawOutput := prefix + "CROSS_BOUNDARY_ANOMALY_MARKER"

	prov := &mockVerifierLLM{
		steps: []mockVerifierStep{
			{id: "a1", name: "read_activity_detail", input: `{"activity_id":501,"offset":0}`},
			{id: "a2", name: "read_activity_detail", input: `{"activity_id":501,"offset":8192}`},
			{id: "a3", name: "read_activity_detail", input: `{"activity_id":999,"offset":0}`}, // out-of-scope id
			{
				id:   "a4",
				name: "submit_finding_verdict",
				input: `{"verdict":"approve","verification_method":"readonly_grounded","anomaly_excerpt":"CROSS_BOUNDARY_ANOMALY_MARKER","baseline_excerpt":"BASELINE_403_DENIED","verification_summary":"分段补读历史输出证实异常标记，历史对照返回 403"}`,
			},
			{text: "只读核验通过"},
		},
	}

	res, err := agent.VerifyFinding(t.Context(), agent.VerifyFindingRequest{
		Mode:     agent.FindingVerifyModeReadonly,
		Provider: prov,
		WorkDir:  t.TempDir(),
		TaskID:   11,
		IntentID: 22,
		Finding: db.RecordFindingInput{
			VulnClass: "InfoLeak",
			Severity:  "medium",
			Summary:   "boundary marker leaked",
			Evidence:  "found CROSS_BOUNDARY_ANOMALY_MARKER in output vs BASELINE_403_DENIED",
		},
		Activities: []db.IntentExternalActivity{
			{
				ResultActivityID: 501,
				Tool:             "Bash",
				IsError:          false,
				Input:            longInput,
				Output:           rawOutput,
				OutputBytes:      len(rawOutput),
			},
			{
				ResultActivityID: 502,
				Tool:             "Bash",
				IsError:          true,
				Output:           "BASELINE_403_DENIED",
				OutputBytes:      len("BASELINE_403_DENIED"),
			},
		},
		ReadActivityDetail: func(_ context.Context, actID int64, offset int) (*db.ActivityDetailChunk, error) {
			if actID != 501 {
				return nil, db.ErrActivityNotFound
			}
			chunk, startOffset, total, next, trunc, err := db.SliceUTF8Chunk(rawOutput, offset, db.MaxActivityDetailReadBytes)
			if err != nil {
				return nil, err
			}
			return &db.ActivityDetailChunk{
				ActivityID: 501,
				Kind:       "tool_result",
				Tool:       "Bash",
				IsError:    false,
				Content:    chunk,
				Offset:     startOffset,
				NextOffset: next,
				TotalBytes: total,
				Truncated:  trunc,
			}, nil
		},
		NonStreaming: true,
	})
	if err != nil {
		t.Fatalf("VerifyFinding failed: %v", err)
	}
	if res.Verdict != agent.VerdictApprove || res.Method != agent.VerifyMethodReadonlyGrounded {
		t.Fatalf("unexpected verdict: %+v", res)
	}
	// Verify initial user prompt truncated input (>1536 runes) and preserved read_activity_detail hint.
	var userTexts []string
	for _, msg := range prov.requests[0].Messages {
		if msg.Role == llm.RoleUser {
			userTexts = append(userTexts, msg.Text())
		}
	}
	firstUser := strings.Join(userTexts, "\n")
	if !strings.Contains(firstUser, "...(truncated)") {
		t.Fatalf("expected truncated input marker in user prompt")
	}
	if !strings.Contains(firstUser, `"activity_id": 501`) {
		t.Fatalf("expected JSON activity_id 501 in user prompt")
	}
}

func TestScopedTrafficToolsEnforceTaskAndIntentIsolationAndResponseOnlyGrounding(t *testing.T) {
	dir := t.TempDir()
	tr, err := traffic.Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	writeBlob := func(raw []byte) string {
		t.Helper()
		sum := sha256.Sum256(raw)
		h := hex.EncodeToString(sum[:])
		p := filepath.Join(dir, "_blobs", "sha256", h[:2], h+".bin")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		return h
	}

	save := func(id, ownerTask string, intentID int64, pathStr string, reqBody, respBody []byte, reqBlobHash, respBlobHash string) {
		t.Helper()
		var reqBlobVal, respBlobVal any
		if reqBlobHash != "" {
			reqBlobVal = reqBlobHash
		}
		if respBlobHash != "" {
			respBlobVal = respBlobHash
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,sandbox_scope,sandbox_owner_id,intent_id)
VALUES(?,?,?,?,?,?,?,?,?,?,'','task',?,?)`,
			id, time.Now().Unix(), "app.local", "POST", pathStr, "http://app.local"+pathStr, 200, "text/plain", len(reqBody), len(respBody), ownerTask, intentID); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob) VALUES(?,?,?,?,?,?,?)`,
			id, "POST "+pathStr+" HTTP/1.1\nHost: app.local\n", reqBody, reqBlobVal, "HTTP/1.1 200 OK\nContent-Type: text/plain\n", respBody, respBlobVal); err != nil {
			t.Fatal(err)
		}
		for _, h := range []string{reqBlobHash, respBlobHash} {
			if h != "" {
				if _, err := tr.DB().Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, h, id); err != nil {
					t.Fatal(err)
				}
			}
		}
	}

	largeReq := []byte("REQ_SECRET_BLOB_" + strings.Repeat("r", 70*1024))
	largeResp := []byte("RESP_SECRET_BLOB_" + strings.Repeat("p", 70*1024))
	otherResp := []byte("OTHER_TASK_BLOB_" + strings.Repeat("o", 70*1024))
	reqHash := writeBlob(largeReq)
	respHash := writeBlob(largeResp)
	otherHash := writeBlob(otherResp)

	save("t1-i10", "1", 10, "/secret", []byte("REQ_PAYLOAD_ONLY"), []byte("RESP_ANOMALY_OK"), "", "")
	save("t1-i0", "1", 0, "/task-level", []byte("req0"), []byte("RESP_TASK_ONLY_OK"), "", "")
	save("t1-i20", "1", 20, "/other-intent", []byte("req20"), []byte("RESP_OTHER_INTENT"), "", "")
	save("t2-i10", "2", 10, "/other-task", []byte("reqt2"), []byte("RESP_OTHER_TASK"), "", "")
	save("t1-blob", "1", 10, "/big", []byte("PREVIEW"), []byte("PREVIEW"), reqHash, respHash)
	save("t2-blob", "2", 10, "/big2", []byte("small"), []byte("PREVIEW"), "", otherHash)

	type obsEvent struct {
		text  string
		fresh bool
	}
	var observed []obsEvent
	tools := buildScopedTrafficTools(tr, traffic.EvidenceScope{
		TaskID:                "1",
		IntentID:              10,
		IncludeTaskOnlyIntent: true,
	}, nil, func(text string, fromCurrentSession bool) {
		observed = append(observed, obsEvent{text: text, fresh: fromCurrentSession})
	})
	toolByName := map[string]actool.CoreTool{}
	for _, tl := range tools {
		toolByName[tl.Name()] = tl
	}

	// 1) traffic_search includes Task 1 Intent 10 + Task 1 Intent 0, excludes Intent 20 and Task 2.
	sRes, err := toolByName["traffic_search"].Call(t.Context(), json.RawMessage(`{"limit":15}`), nil)
	if err != nil || sRes.IsError {
		t.Fatalf("traffic_search failed: err=%v res=%s", err, sRes.Flatten())
	}
	sTxt := sRes.Flatten()
	for _, want := range []string{"t1-i10", "t1-i0", "t1-blob"} {
		if !strings.Contains(sTxt, want) {
			t.Fatalf("traffic_search missing %s: %s", want, sTxt)
		}
	}
	for _, forbid := range []string{"t1-i20", "t2-i10", "t2-blob"} {
		if strings.Contains(sTxt, forbid) {
			t.Fatalf("traffic_search leaked out-of-scope %s: %s", forbid, sTxt)
		}
	}

	// 2) traffic_get succeeds for t1-i10 & t1-i0, observes ONLY response text (never REQ_PAYLOAD_ONLY).
	gRes, err := toolByName["traffic_get"].Call(t.Context(), json.RawMessage(`{"id":"t1-i10"}`), nil)
	if err != nil || gRes.IsError {
		t.Fatalf("traffic_get t1-i10 failed: err=%v res=%s", err, gRes.Flatten())
	}
	var obsTexts []string
	for _, ev := range observed {
		obsTexts = append(obsTexts, ev.text)
		if ev.fresh {
			t.Fatalf("without active verifier session markers, observed response should be historical: %+v", ev)
		}
	}
	joinedObs := strings.Join(obsTexts, "\n")
	if !strings.Contains(joinedObs, "RESP_ANOMALY_OK") {
		t.Fatalf("expected response observed, got %q", joinedObs)
	}
	if strings.Contains(joinedObs, "REQ_PAYLOAD_ONLY") {
		t.Fatalf("request body must never enter response grounding corpus: %q", joinedObs)
	}

	// 3) traffic_get denies other intent and other task.
	for _, deniedID := range []string{"t1-i20", "t2-i10"} {
		dRes, err := toolByName["traffic_get"].Call(t.Context(), json.RawMessage(`{"id":"`+deniedID+`"}`), nil)
		if err != nil || !dRes.IsError {
			t.Fatalf("expected traffic_get %s denied, got err=%v isErr=%v text=%s", deniedID, err, dRes.IsError, dRes.Flatten())
		}
	}

	// 4) traffic_blob: response blob enters observed; request blob does NOT; Task 2 blob is denied.
	observed = nil
	bReq, err := toolByName["traffic_blob"].Call(t.Context(), json.RawMessage(`{"hash":"`+reqHash+`","offset":0,"length":256}`), nil)
	if err != nil || bReq.IsError {
		t.Fatalf("traffic_blob req failed: err=%v res=%s", err, bReq.Flatten())
	}
	if len(observed) != 0 {
		t.Fatalf("request blob must not enter response grounding corpus: %v", observed)
	}
	bResp, err := toolByName["traffic_blob"].Call(t.Context(), json.RawMessage(`{"hash":"`+respHash+`","offset":0,"length":256}`), nil)
	if err != nil || bResp.IsError {
		t.Fatalf("traffic_blob resp failed: err=%v res=%s", err, bResp.Flatten())
	}
	obsTexts = nil
	for _, ev := range observed {
		obsTexts = append(obsTexts, ev.text)
	}
	if !strings.Contains(strings.Join(obsTexts, "\n"), "RESP_SECRET_BLOB_") {
		t.Fatalf("response blob missing from grounding corpus: %v", observed)
	}
	bOther, err := toolByName["traffic_blob"].Call(t.Context(), json.RawMessage(`{"hash":"`+otherHash+`","offset":0,"length":256}`), nil)
	if err != nil || !bOther.IsError {
		t.Fatalf("expected cross-task blob denied, got err=%v isErr=%v text=%s", err, bOther.IsError, bOther.Flatten())
	}

	// 5) Without intent_id (IntentID=0), Task 1 traffic across all intents is allowed while Task 2 stays denied.
	taskWide := buildScopedTrafficTools(tr, traffic.EvidenceScope{TaskID: "1"}, nil, nil)
	var getWide actool.CoreTool
	for _, tl := range taskWide {
		if tl.Name() == "traffic_get" {
			getWide = tl
		}
	}
	if r, err := getWide.Call(t.Context(), json.RawMessage(`{"id":"t1-i20"}`), nil); err != nil || r.IsError {
		t.Fatalf("task-wide scope should allow t1-i20: err=%v res=%s", err, r.Flatten())
	}
	if r, err := getWide.Call(t.Context(), json.RawMessage(`{"id":"t2-i10"}`), nil); err != nil || !r.IsError {
		t.Fatalf("task-wide scope must still deny t2-i10: err=%v res=%s", err, r.Flatten())
	}
}

func TestActiveModeTrafficSeparationWithRealTrafficStore(t *testing.T) {
	dir := t.TempDir()
	tr, err := traffic.Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	insertEx := func(id, sid string, ts int64, respBody []byte, spill bool) string {
		t.Helper()
		var respBlobVal any
		inline := respBody
		var hash string
		if spill {
			sum := sha256.Sum256(respBody)
			hash = hex.EncodeToString(sum[:])
			p := filepath.Join(dir, "_blobs", "sha256", hash[:2], hash+".bin")
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, respBody, 0o644); err != nil {
				t.Fatal(err)
			}
			respBlobVal = hash
			inline = []byte("PREVIEW")
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,sandbox_scope,sandbox_owner_id,session_id,intent_id)
VALUES(?,?,?,?,?,?,?,?,?,?,'','task','1',?,10)`,
			id, ts, "app.local", "GET", "/check", "http://app.local/check?id="+id, 200, "text/plain", 0, len(respBody), sid); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body,resp_blob) VALUES(?,?,?,?,?,?)`,
			id, "GET /check HTTP/1.1\n", []byte(""), "HTTP/1.1 200 OK\n", inline, respBlobVal); err != nil {
			t.Fatal(err)
		}
		if hash != "" {
			if _, err := tr.DB().Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, hash, id); err != nil {
				t.Fatal(err)
			}
		}
		return hash
	}

	stubBash := actool.Build(actool.Spec{
		Name:   "Bash",
		Schema: map[string]any{"type": "object"},
		Run: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return actool.Text("unrelated probe ok"), nil
		},
	})

	// Case 1: Matching session_id succeeds; historical (old ts OR different non-empty session_id even with newer ts) is rejected for active anomaly_excerpt.
	prov1 := &mockVerifierLLM{
		steps: []mockVerifierStep{
			{id: "s1", name: "Bash", input: `{}`},
			{id: "s2", name: "traffic_get", input: `{"id":"hist-old-ts"}`},
			{id: "s3", name: "traffic_get", input: `{"id":"hist-other-sid"}`},
			// Attempt 1: historical old transparent response -> MUST fail.
			{id: "s4", name: "submit_finding_verdict", input: `{"verdict":"approve","verification_method":"active_reproduced","anomaly_excerpt":"OLD_TRANSPARENT_ANOMALY","baseline_excerpt":"unrelated probe ok","verification_summary":"old transparent"}`},
			// Attempt 2: different non-empty session_id even with newer ts -> MUST fail.
			{id: "s5", name: "submit_finding_verdict", input: `{"verdict":"approve","verification_method":"active_reproduced","anomaly_excerpt":"OTHER_WORKER_SESSION_ANOMALY","baseline_excerpt":"unrelated probe ok","verification_summary":"other worker sid"}`},
			// Now read response captured by THIS verifier session_id -> MUST succeed (using historical response as baseline).
			{id: "s6", name: "traffic_get", input: `{"id":"cur-sid"}`},
			{id: "s7", name: "submit_finding_verdict", input: `{"verdict":"approve","verification_method":"active_reproduced","anomaly_excerpt":"CURRENT_VERIFIER_SID_ANOMALY","baseline_excerpt":"OLD_TRANSPARENT_ANOMALY","verification_summary":"本次核验会话新捕获响应证实异常，历史响应作对照"}`},
			{text: "ok"},
		},
	}

	res1, err := agent.VerifyFinding(t.Context(), agent.VerifyFindingRequest{
		Mode:        agent.FindingVerifyModeActive,
		Provider:    prov1,
		WorkDir:     t.TempDir(),
		TaskID:      1,
		IntentID:    10,
		ActiveTools: []actool.CoreTool{stubBash},
		BuildTrafficTools: func(tc agent.VerifierTrafficContext) []actool.CoreTool {
			insertEx("hist-old-ts", "", tc.StartedAt-30, []byte("OLD_TRANSPARENT_ANOMALY"), false)
			insertEx("hist-other-sid", "exp1-worker-i10", tc.StartedAt+10, []byte("OTHER_WORKER_SESSION_ANOMALY"), false)
			insertEx("cur-sid", tc.SessionID, tc.StartedAt-5, []byte("CURRENT_VERIFIER_SID_ANOMALY"), false)
			return buildScopedTrafficTools(tr, traffic.EvidenceScope{
				TaskID:                "1",
				IntentID:              10,
				IncludeTaskOnlyIntent: true,
				VerifySessionID:       tc.SessionID,
				VerifyStartedAt:       tc.StartedAt,
			}, nil, tc.ObserveResponse)
		},
		NonStreaming: true,
	})
	if err != nil || res1 == nil || res1.Verdict != agent.VerdictApprove {
		t.Fatalf("Case 1 (session_id match) failed: res=%+v err=%v", res1, err)
	}
	if got := strings.Count(strings.Join(prov1.toolResults, "\n"), "本次核验会话新捕获的流量响应"); got < 2 {
		t.Fatalf("expected both historical traffic approve attempts rejected, got %d matches in:\n%s", got, strings.Join(prov1.toolResults, "\n---\n"))
	}

	// Case 2: Transparent mode (empty session_id, ts >= StartedAt) succeeds via spilled traffic_blob,
	// while a historical spilled blob (other session_id even with newer ts) is rejected for active anomaly_excerpt.
	var oldBlobHash, freshBlobHash string
	prov2 := &mockVerifierLLM{
		steps: []mockVerifierStep{
			{id: "t1", name: "Bash", input: `{}`},
			{id: "t2", name: "traffic_blob", input: `{"hash":"__OLD_BLOB__","offset":0,"length":256}`},
			{id: "t3", name: "submit_finding_verdict", input: `{"verdict":"approve","verification_method":"active_reproduced","anomaly_excerpt":"HISTORICAL_OTHER_SID_BLOB_ANOMALY","baseline_excerpt":"unrelated probe ok","verification_summary":"historical blob should fail active anomaly"}`},
			{id: "t4", name: "traffic_blob", input: `{"hash":"__FRESH_BLOB__","offset":0,"length":256}`},
			{id: "t5", name: "submit_finding_verdict", input: `{"verdict":"approve","verification_method":"active_reproduced","anomaly_excerpt":"TRANSPARENT_FRESH_BLOB_ANOMALY","baseline_excerpt":"HISTORICAL_OTHER_SID_BLOB_ANOMALY","verification_summary":"透明通道本次核验新捕获的大响应体证实异常，历史大响应体作对照"}`},
			{text: "ok"},
		},
	}
	res2, err := agent.VerifyFinding(t.Context(), agent.VerifyFindingRequest{
		Mode:        agent.FindingVerifyModeActive,
		Provider:    prov2,
		WorkDir:     t.TempDir(),
		TaskID:      1,
		IntentID:    10,
		ActiveTools: []actool.CoreTool{stubBash},
		BuildTrafficTools: func(tc agent.VerifierTrafficContext) []actool.CoreTool {
			oldBlobHash = insertEx("other-sid-blob", "exp1-worker-i10", tc.StartedAt+5, []byte("HISTORICAL_OTHER_SID_BLOB_ANOMALY_"+strings.Repeat("h", 70*1024)), true)
			freshBlobHash = insertEx("trans-fresh-blob", "", tc.StartedAt+1, []byte("TRANSPARENT_FRESH_BLOB_ANOMALY_"+strings.Repeat("z", 70*1024)), true)
			prov2.steps[1].input = `{"hash":"` + oldBlobHash + `","offset":0,"length":256}`
			prov2.steps[3].input = `{"hash":"` + freshBlobHash + `","offset":0,"length":256}`
			return buildScopedTrafficTools(tr, traffic.EvidenceScope{
				TaskID:                "1",
				IntentID:              10,
				IncludeTaskOnlyIntent: true,
				VerifySessionID:       tc.SessionID,
				VerifyStartedAt:       tc.StartedAt,
			}, nil, tc.ObserveResponse)
		},
		NonStreaming: true,
	})
	if err != nil || res2 == nil || res2.Verdict != agent.VerdictApprove {
		t.Fatalf("Case 2 (transparent fresh blob) failed: res=%+v err=%v", res2, err)
	}
	if !strings.Contains(strings.Join(prov2.toolResults, "\n"), "本次核验会话新捕获的流量响应") {
		t.Fatalf("expected historical blob approve attempt rejected in active mode: %v", prov2.toolResults)
	}
}
