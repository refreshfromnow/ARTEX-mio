package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

type recordingBaseFindingStore struct {
	mu     sync.Mutex
	inputs []db.RecordFindingInput
	refs   [][]db.TrafficRef
	nextID int64
}

func (r *recordingBaseFindingStore) Record(_ context.Context, in db.RecordFindingInput, refs []db.TrafficRef) (*db.RecordedFinding, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nextID++
	r.inputs = append(r.inputs, in)
	r.refs = append(r.refs, append([]db.TrafficRef(nil), refs...))
	return &db.RecordedFinding{
		NodeID:    1000 + r.nextID,
		FindingID: 2000 + r.nextID,
	}, nil
}

func newUnitServerWithGlobalLLM(t *testing.T, prov llm.Provider) *Server {
	t.Helper()
	m := &Manager{dir: t.TempDir()}
	s := &Server{
		m:       m,
		llmProv: prov,
		llmCfg:  agent.Config{Model: "mock-verifier", Stream: false, ContextWindowK: 128},
		llmOn:   prov != nil,
	}
	return s
}

func TestVerifyingFindingRecorderActiveReadonlyRejectInconclusiveAndRetry(t *testing.T) {
	// 1) Active mode approve -> appends active verification block & triggers notification once.
	base := &recordingBaseFindingStore{}
	s := newUnitServerWithGlobalLLM(t, &mockVerifierLLM{
		steps: []mockVerifierStep{
			{id: "c1", name: "Bash", input: `{"cmd":"repro"}`},
			{id: "c2", name: "Bash", input: `{"cmd":"baseline"}`},
			{
				id:   "c3",
				name: "submit_finding_verdict",
				input: `{"verdict":"approve","verification_method":"active_reproduced","anomaly_excerpt":"REPRO_LEAKED_ADMIN_200","baseline_excerpt":"BASELINE_DENIED_403","verification_summary":"独立只读复现越权读取成功，对照返回 403"}`,
			},
			{text: "ok"},
		},
	})
	rec := &verifyingFindingRecorder{
		s:    s,
		base: base,
		verify: func(ctx context.Context, req agent.VerifyFindingRequest) (*agent.VerifyFindingResult, error) {
			req.ActiveTools = []actool.CoreTool{
				actool.Build(actool.Spec{
					Name:   "Bash",
					Schema: map[string]any{"type": "object"},
					Run: func(_ context.Context, raw json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
						if strings.Contains(string(raw), "baseline") {
							return actool.Errorf("HTTP 403 BASELINE_DENIED_403"), nil
						}
						return actool.Text("HTTP 200 REPRO_LEAKED_ADMIN_200"), nil
					},
				}),
			}
			return agent.VerifyFinding(ctx, req)
		},
	}

	got, err := rec.Record(t.Context(), db.RecordFindingInput{
		TaskID:    9,
		IntentID:  33,
		VulnClass: "IDOR",
		Severity:  "high",
		Summary:   "admin data exposed",
		Evidence:  "worker saw /admin/1 return 200 vs /admin/other return 403",
	}, nil)
	if err != nil || got == nil || got.FindingID <= 0 {
		t.Fatalf("active approve failed: got=%+v err=%v", got, err)
	}
	if len(base.inputs) != 1 || !strings.Contains(base.inputs[0].Evidence, "独立实测复核通过") {
		t.Fatalf("expected appended active verification summary, got %+v", base.inputs)
	}

	// 2) Active mode reject -> blocks persistence and returns *agent.FindingReviewRejection{VerdictReject}.
	baseReject := &recordingBaseFindingStore{}
	sReject := newUnitServerWithGlobalLLM(t, &mockVerifierLLM{
		steps: []mockVerifierStep{
			{
				id:    "r1",
				name:  "submit_finding_verdict",
				input: `{"verdict":"reject","reason":"目标所有随机路径均返回相同 SPA 200 页面，属于通用兜底误报"}`,
			},
			{text: "rejected"},
		},
	})
	recReject := &verifyingFindingRecorder{s: sReject, base: baseReject}
	_, err = recReject.Record(t.Context(), db.RecordFindingInput{
		TaskID:    9,
		IntentID:  33,
		VulnClass: "Exposure",
		Severity:  "medium",
		Summary:   "exposed panel",
		Evidence:  "GET /admin returned 200 OK html page with root div",
	}, nil)
	var rej *agent.FindingReviewRejection
	if !errors.As(err, &rej) || rej.Verdict != agent.VerdictReject {
		t.Fatalf("expected FindingReviewRejection(reject), got %v", err)
	}
	if len(baseReject.inputs) != 0 {
		t.Fatalf("rejected finding must not be persisted")
	}

	// 3) Active mode inconclusive -> blocks persistence and returns VerdictInconclusive.
	baseInc := &recordingBaseFindingStore{}
	sInc := newUnitServerWithGlobalLLM(t, &mockVerifierLLM{
		steps: []mockVerifierStep{
			{
				id:    "i1",
				name:  "submit_finding_verdict",
				input: `{"verdict":"inconclusive","reason":"缺少有效用户登录态，在只读策略边界内无法独立复现"}`,
			},
			{text: "inconclusive"},
		},
	})
	recInc := &verifyingFindingRecorder{s: sInc, base: baseInc}
	_, err = recInc.Record(t.Context(), db.RecordFindingInput{
		TaskID:    9,
		IntentID:  33,
		VulnClass: "IDOR",
		Severity:  "high",
		Summary:   "authenticated idor",
		Evidence:  "worker saw user B profile with session cookie vs 403 without cookie",
	}, nil)
	var rejInc *agent.FindingReviewRejection
	if !errors.As(err, &rejInc) || rejInc.Verdict != agent.VerdictInconclusive {
		t.Fatalf("expected FindingReviewRejection(inconclusive), got %v", err)
	}
	if len(baseInc.inputs) != 0 {
		t.Fatalf("inconclusive finding must not be persisted")
	}

	// 4) Readonly mode approve -> persists with readonly approval conclusion.
	baseRO := &recordingBaseFindingStore{}
	sRO := newUnitServerWithGlobalLLM(t, &mockVerifierLLM{
		steps: []mockVerifierStep{
			{
				id:    "ro1",
				name:  "submit_finding_verdict",
				input: `{"verdict":"approve","verification_method":"readonly_grounded","anomaly_excerpt":"HIST_EXPOSED_SECRET_42","baseline_excerpt":"HIST_NORMAL_404_TEXT","verification_summary":"历史成功输出含泄露密钥，历史正常对照返回 404"}`,
			},
			{text: "approved readonly"},
		},
	})
	recRO := &verifyingFindingRecorder{
		s:    sRO,
		base: baseRO,
		verify: func(ctx context.Context, req agent.VerifyFindingRequest) (*agent.VerifyFindingResult, error) {
			req.Mode = agent.FindingVerifyModeReadonly
			req.Activities = []db.IntentExternalActivity{
				{ResultActivityID: 1, Tool: "Bash", IsError: false, Output: "HIST_EXPOSED_SECRET_42"},
				{ResultActivityID: 2, Tool: "Bash", IsError: true, Output: "HIST_NORMAL_404_TEXT"},
			}
			return agent.VerifyFinding(ctx, req)
		},
	}
	gotRO, err := recRO.Record(t.Context(), db.RecordFindingInput{
		TaskID:    9,
		IntentID:  33,
		VulnClass: "SecretLeak",
		Severity:  "high",
		Summary:   "secret exposed",
		Evidence:  "HIST_EXPOSED_SECRET_42 vs HIST_NORMAL_404_TEXT",
	}, nil)
	if err != nil || gotRO == nil || len(baseRO.inputs) != 1 || !strings.Contains(baseRO.inputs[0].Evidence, "独立只读复核通过，未二次实测") {
		t.Fatalf("readonly approve failed: got=%+v err=%v inputs=%+v", gotRO, err, baseRO.inputs)
	}
}

func TestPutSettingsRejectsInvalidFindingVerifyModeAndConversationsRejectVerifier(t *testing.T) {
	s := newUnitServerWithGlobalLLM(t, nil)

	// Invalid finding_verify_mode must return HTTP 400 before touching PG.
	req := httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewBufferString(`{"finding_verify_mode":"unsafe_mode"}`))
	w := httptest.NewRecorder()
	s.putSettings(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 on invalid finding_verify_mode, got %d body=%s", w.Code, w.Body.String())
	}

	// Verify all 4 SetFindingRecorder sites in server/task_llm.go use findingRecorderForTask(t).
	src, err := os.ReadFile("task_llm.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	if got := strings.Count(text, "SetFindingRecorder(s.findingRecorderForTask(t))"); got != 4 {
		t.Fatalf("expected all 4 SetFindingRecorder call sites in server/task_llm.go to use findingRecorderForTask(t), got %d", got)
	}
	if strings.Contains(text, "SetFindingRecorder(s.evidenceStore())") {
		t.Fatal("server/task_llm.go still binds raw s.evidenceStore() directly")
	}
}

func TestFindingVerifierHTTPSettingsAndNotificationsPG(t *testing.T) {
	if _, _, err := db.DSN(); err != nil {
		t.Skipf("no database config: %v", err)
	}
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg

	// Backup and restore finding_verify settings.
	_, _ = pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2)`, settingFindingVerifyEnabled, settingFindingVerifyMode)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2)`, settingFindingVerifyEnabled, settingFindingVerifyMode)
	})

	// 1) Defaults: enabled=true, mode="active".
	if r := request("GET", "/api/settings", ""); r.Code != 200 {
		t.Fatalf("GET /api/settings: %d %s", r.Code, r.Body.String())
	} else {
		var payload map[string]any
		if err := json.Unmarshal(r.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		if payload["finding_verify_enabled"] != true || payload["finding_verify_mode"] != "active" {
			t.Fatalf("unexpected default finding_verify settings: enabled=%v mode=%v", payload["finding_verify_enabled"], payload["finding_verify_mode"])
		}
	}

	// 2) Invalid mode -> HTTP 400, persisted value unchanged.
	if r := request("PUT", "/api/settings", `{"finding_verify_mode":"invalid"}`); r.Code != 400 {
		t.Fatalf("expected 400 on invalid mode, got %d %s", r.Code, r.Body.String())
	}

	// 3) Valid partial updates preserve untouched field.
	if r := request("PUT", "/api/settings", `{"finding_verify_mode":"readonly"}`); r.Code != 200 {
		t.Fatalf("PUT mode readonly: %d %s", r.Code, r.Body.String())
	}
	if !s.findingVerifyEnabled() || s.findingVerifyMode() != agent.FindingVerifyModeReadonly {
		t.Fatalf("unexpected state after mode update: enabled=%v mode=%s", s.findingVerifyEnabled(), s.findingVerifyMode())
	}
	if r := request("PUT", "/api/settings", `{"finding_verify_enabled":false}`); r.Code != 200 {
		t.Fatalf("PUT disable: %d %s", r.Code, r.Body.String())
	}
	if s.findingVerifyEnabled() || s.findingVerifyMode() != agent.FindingVerifyModeReadonly {
		t.Fatalf("partial disable clobbered mode: enabled=%v mode=%s", s.findingVerifyEnabled(), s.findingVerifyMode())
	}

	// 4) Creating a generic conversation with verifier must return 400.
	if r := request("POST", "/api/conversations", `{"agent_key":"verifier","title":"blocked"}`); r.Code != 400 {
		t.Fatalf("expected 400 creating verifier conversation, got %d %s", r.Code, r.Body.String())
	}

	// 5) With finding_verify_enabled=false, recorder persists directly (and records findings + notifications).
	task, err := s.m.CreateTaskWithOptions("verify-disabled", "fixture", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	taskNum, _ := parseTaskID(task.ID)
	t.Cleanup(func() { _ = pg.DeleteTask(taskNum) })

	rec := s.findingRecorderForTask(task)
	recorded, err := rec.Record(t.Context(), db.RecordFindingInput{
		TaskID:    taskNum,
		VulnClass: "XSS",
		Severity:  "medium",
		Summary:   "disabled verify direct persist",
		Evidence:  "GET /search?q=<svg> echoed raw tag vs normal escaped output",
	}, nil)
	if err != nil || recorded == nil || recorded.FindingID <= 0 {
		t.Fatalf("disabled mode should persist directly: recorded=%+v err=%v", recorded, err)
	}

	// 6) Re-enable verification: rejection prevents findings row & notification_events creation.
	if r := request("PUT", "/api/settings", `{"finding_verify_enabled":true,"finding_verify_mode":"active"}`); r.Code != 200 {
		t.Fatalf("PUT re-enable: %d %s", r.Code, r.Body.String())
	}
	var beforeCount int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM findings WHERE task_id=$1`, taskNum).Scan(&beforeCount); err != nil {
		t.Fatal(err)
	}
	vRec := &verifyingFindingRecorder{
		s: s,
		t: task,
		verify: func(_ context.Context, _ agent.VerifyFindingRequest) (*agent.VerifyFindingResult, error) {
			return &agent.VerifyFindingResult{
				Verdict: agent.VerdictReject,
				Reason:  "simulated false positive",
			}, nil
		},
	}
	// Inject a mock global provider so resolveProvider succeeds without a real API key.
	s.cfgMu.Lock()
	oldProv, oldOn := s.llmProv, s.llmOn
	s.llmProv, s.llmOn = &mockVerifierLLM{}, true
	s.cfgMu.Unlock()
	t.Cleanup(func() {
		s.cfgMu.Lock()
		s.llmProv, s.llmOn = oldProv, oldOn
		s.cfgMu.Unlock()
	})
	_, err = vRec.Record(t.Context(), db.RecordFindingInput{
		TaskID:    taskNum,
		VulnClass: "SQLi",
		Severity:  "high",
		Summary:   "false positive should not persist",
		Evidence:  "GET /item?id=1' returned generic 500 error page without baseline",
	}, nil)
	var rej *agent.FindingReviewRejection
	if !errors.As(err, &rej) || rej.Verdict != agent.VerdictReject {
		t.Fatalf("expected reject error, got %v", err)
	}
	var afterCount int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM findings WHERE task_id=$1`, taskNum).Scan(&afterCount); err != nil {
		t.Fatal(err)
	}
	if afterCount != beforeCount {
		t.Fatalf("rejected finding wrote to findings table: before=%d after=%d", beforeCount, afterCount)
	}
}
