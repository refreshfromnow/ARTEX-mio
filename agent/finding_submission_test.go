package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
)

type stubFindingRecorder struct {
	fn func(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error)
}

func (s stubFindingRecorder) Record(ctx context.Context, in db.RecordFindingInput, refs []db.TrafficRef) (*db.RecordedFinding, error) {
	return s.fn(ctx, in, refs)
}

func newUnitSubmissionToolSet(t *testing.T, intentID int64, hasExt bool) *ToolSet {
	t.Helper()
	ts := NewToolSet(nil, "work#1")
	ts.SetTaskID(42)
	ts.intentLookup = func(id int64) (*db.Node, error) {
		if id == intentID {
			return &db.Node{ID: intentID, Kind: db.KindIntent, State: "running"}, nil
		}
		if id == 999 {
			return &db.Node{ID: 999, Kind: db.KindFact, State: "confirmed"}, nil
		}
		return nil, nil
	}
	ts.externalCheckFn = func(_ context.Context, gotIntent int64) (bool, error) {
		if gotIntent != intentID {
			return false, nil
		}
		return hasExt, nil
	}
	return ts
}

func TestFindingSubmissionEvidenceLengthAndRequiredFields(t *testing.T) {
	ts := newUnitSubmissionToolSet(t, 101, true)
	called := 0
	ts.SetFindingRecorder(stubFindingRecorder{fn: func(_ context.Context, in db.RecordFindingInput, _ []db.TrafficRef) (*db.RecordedFinding, error) {
		called++
		return &db.RecordedFinding{NodeID: 501, FindingID: 601}, nil
	}})

	// Whitespace-padded short string has > 20 bytes but < 20 non-whitespace runes.
	res, err := ts.addFinding().Call(t.Context(), json.RawMessage(`{
		"vulnclass":"IDOR",
		"severity":"high",
		"summary":"unauth access",
		"evidence":"  short   proof  12345  ",
		"intent_id":101
	}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "20 个非空白字符") {
		t.Fatalf("expected >=20 non-whitespace evidence rejection, got isErr=%v text=%s", res.IsError, res.Flatten())
	}
	if called != 0 {
		t.Fatalf("recorder should not be called on short evidence, got %d", called)
	}

	// Valid >=20 non-whitespace runes succeeds.
	res, err = ts.addFinding().Call(t.Context(), json.RawMessage(`{
		"vulnclass":"IDOR",
		"severity":"high",
		"summary":"unauth access",
		"evidence":"GET /api/orders/2 -> 200 OK leaked email vs /api/orders/999 -> 403",
		"intent_id":101
	}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError || !strings.HasPrefix(res.Flatten(), "finding recorded: 501") {
		t.Fatalf("expected success, got isErr=%v text=%s", res.IsError, res.Flatten())
	}
	if called != 1 || ts.Writes().Findings != 1 {
		t.Fatalf("unexpected counts called=%d writes=%+v", called, ts.Writes())
	}
}

func TestFindingSubmissionIntentAutoFillOwnershipAndExternalCheck(t *testing.T) {
	// 1) Auto-fill from ownerNode when omitted.
	ts := newUnitSubmissionToolSet(t, 101, true)
	ts.SetOwnerNode(101)
	var seenIntent int64
	ts.SetFindingRecorder(stubFindingRecorder{fn: func(_ context.Context, in db.RecordFindingInput, _ []db.TrafficRef) (*db.RecordedFinding, error) {
		seenIntent = in.IntentID
		return &db.RecordedFinding{NodeID: 502, FindingID: 602}, nil
	}})
	res, err := ts.addFinding().Call(t.Context(), json.RawMessage(`{
		"vulnclass":"SQLi",
		"severity":"high",
		"summary":"boolean blind sqli",
		"evidence":"id=1 AND 1=1 -> 200 (10 rows) vs id=1 AND 1=2 -> 200 (0 rows)"
	}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("expected ownerNode auto-fill success: err=%v res=%s", err, res.Flatten())
	}
	if seenIntent != 101 {
		t.Fatalf("expected auto-filled intent 101, got %d", seenIntent)
	}

	// 2) Auto-fill from RunInfoFrom(ctx).IntentID when ownerNode is 0.
	ts2 := newUnitSubmissionToolSet(t, 202, true)
	var seenIntent2 int64
	ts2.SetFindingRecorder(stubFindingRecorder{fn: func(_ context.Context, in db.RecordFindingInput, _ []db.TrafficRef) (*db.RecordedFinding, error) {
		seenIntent2 = in.IntentID
		return &db.RecordedFinding{NodeID: 503, FindingID: 603}, nil
	}})
	ctxWithRun := WithRunInfo(t.Context(), RunInfo{TaskID: 42, IntentID: 202})
	res, err = ts2.addFinding().Call(ctxWithRun, json.RawMessage(`{
		"vulnclass":"SSRF",
		"severity":"high",
		"summary":"internal metadata ssrf",
		"evidence":"url=http://169.254.169.254 returned ami-id vs external url returned 400"
	}`), nil)
	if err != nil || res.IsError || seenIntent2 != 202 {
		t.Fatalf("expected RunInfo auto-fill intent 202: err=%v isErr=%v intent=%d text=%s", err, res.IsError, seenIntent2, res.Flatten())
	}

	// 3) Foreign or non-intent intent_id rejected.
	for _, badID := range []string{"777", "999"} {
		res, err = ts.addFinding().Call(t.Context(), json.RawMessage(`{
			"vulnclass":"XSS",
			"severity":"medium",
			"summary":"reflected xss",
			"evidence":"q=<svg/onload=1> echoed unencoded vs q=normal escaped",
			"intent_id":`+badID+`
		}`), nil)
		if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "有效意图节点") {
			t.Fatalf("expected intent %s rejected, got err=%v isErr=%v text=%s", badID, err, res.IsError, res.Flatten())
		}
	}

	// 4) Missing successful external check rejected.
	tsNoExt := newUnitSubmissionToolSet(t, 101, false)
	recCalls := 0
	tsNoExt.SetFindingRecorder(stubFindingRecorder{fn: func(_ context.Context, _ db.RecordFindingInput, _ []db.TrafficRef) (*db.RecordedFinding, error) {
		recCalls++
		return &db.RecordedFinding{NodeID: 504, FindingID: 604}, nil
	}})
	res, err = tsNoExt.addFinding().Call(t.Context(), json.RawMessage(`{
		"vulnclass":"RCE",
		"severity":"critical",
		"summary":"remote command execution",
		"evidence":"cmd=id returned uid=0(root) vs cmd=noop returned empty output",
		"intent_id":101
	}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "缺少成功完成的外部检查工具结果") {
		t.Fatalf("expected missing external check error, got err=%v isErr=%v text=%s", err, res.IsError, res.Flatten())
	}
	if recCalls != 0 {
		t.Fatalf("recorder called without external check")
	}
}

func TestFindingSubmissionDedupRejectionCapOperationalRetryAndConcurrency(t *testing.T) {
	oldIntel := IntelligenceEnabled
	IntelligenceEnabled = func() bool { return true }
	t.Cleanup(func() { IntelligenceEnabled = oldIntel })

	ts := newUnitSubmissionToolSet(t, 101, true)
	var mode atomic.Int32 // 0=op error, 1=inconclusive, 2=reject, 3=block-for-concurrency
	var recCalls atomic.Int32
	gate := make(chan struct{})
	started := make(chan struct{}, 1)

	ts.SetFindingRecorder(stubFindingRecorder{fn: func(_ context.Context, _ db.RecordFindingInput, _ []db.TrafficRef) (*db.RecordedFinding, error) {
		recCalls.Add(1)
		switch mode.Load() {
		case 0:
			return nil, errors.New("temporary llm timeout")
		case 1:
			return nil, &FindingReviewRejection{Verdict: VerdictInconclusive, Reason: "missing auth cookie to reproduce"}
		case 2:
			return nil, &FindingReviewRejection{Verdict: VerdictReject, Reason: "catch-all 200 fallback page"}
		case 3:
			select {
			case started <- struct{}{}:
			default:
			}
			<-gate
			return nil, &FindingReviewRejection{Verdict: VerdictInconclusive, Reason: "concurrent check inconclusive"}
		default:
			return &db.RecordedFinding{NodeID: 700, FindingID: 800}, nil
		}
	}})

	call := func(body string) (string, bool) {
		t.Helper()
		res, err := ts.addFinding().Call(t.Context(), json.RawMessage(body), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}

	payloadA := `{"vulnclass":"AuthBypass","severity":"high","summary":"admin panel exposure","evidence":"GET /admin returned 200 dashboard vs /random returned 404","intent_id":101,"asset_ids":[2,1]}`
	payloadASameCanon := `{"vulnclass":"authbypass","severity":"HIGH","summary":"admin   panel exposure","evidence":"GET /admin\nreturned 200 dashboard vs /random returned 404","intent_id":101,"asset_ids":[1,2]}`

	// 1) Operational error fails closed, does NOT consume rejection budget, and allows retry.
	mode.Store(0)
	txt, isErr := call(payloadA)
	if !isErr || !strings.Contains(txt, "temporary llm timeout") {
		t.Fatalf("expected operational error, got %v %s", isErr, txt)
	}
	// Retry exact same payload after operational error is allowed.
	mode.Store(1)
	txt, isErr = call(payloadA)
	if !isErr || !strings.Contains(txt, "inconclusive") || !strings.Contains(txt, "lead") {
		t.Fatalf("expected inconclusive rejection with lead hint, got %v %s", isErr, txt)
	}
	if recCalls.Load() != 2 {
		t.Fatalf("expected 2 recorder calls so far, got %d", recCalls.Load())
	}

	// 2) Same canonical content after inconclusive is blocked locally without hitting recorder.
	txt, isErr = call(payloadASameCanon)
	if !isErr || !strings.Contains(txt, "不可原样重复提交") {
		t.Fatalf("expected canonical dedup block after inconclusive, got %v %s", isErr, txt)
	}
	if recCalls.Load() != 2 {
		t.Fatalf("dedup should not invoke recorder again, got %d", recCalls.Load())
	}

	// 3) Concurrent identical calls are serialized/rejected by in-flight guard.
	payloadConc := `{"vulnclass":"LFI","severity":"high","summary":"file read","evidence":"GET /dl?f=../../etc/passwd -> root:x:0 vs /dl?f=none -> 404","intent_id":101}`
	mode.Store(3)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = call(payloadConc)
	}()
	<-started
	txt, isErr = call(payloadConc)
	if !isErr || !strings.Contains(txt, "正在进行入库核验") {
		t.Fatalf("expected concurrent in-flight block, got %v %s", isErr, txt)
	}
	close(gate)
	wg.Wait()

	// 4) Inconclusive verdicts do NOT consume the 2-reject limit: we can still receive 2 valid rejects.
	mode.Store(2)
	payloadB := `{"vulnclass":"SQLi","severity":"high","summary":"case B","evidence":"curl target?id=1' returned 500 error vs target?id=1 returned 200 ok","intent_id":101}`
	txt, isErr = call(payloadB)
	if !isErr || !strings.Contains(txt, "第 1/2 次") {
		t.Fatalf("expected reject 1/2, got %v %s", isErr, txt)
	}
	// Same payloadB is dedup-blocked.
	txt, isErr = call(payloadB)
	if !isErr || !strings.Contains(txt, "不可原样重复提交") {
		t.Fatalf("expected dedup after reject 1/2, got %v %s", isErr, txt)
	}

	payloadC := `{"vulnclass":"SQLi","severity":"high","summary":"case C","evidence":"curl target?id=2' returned 500 error vs target?id=2 returned 200 ok","intent_id":101}`
	txt, isErr = call(payloadC)
	if !isErr || !strings.Contains(txt, "第 2/2 次") {
		t.Fatalf("expected reject 2/2, got %v %s", isErr, txt)
	}

	// 5) Third distinct submission on the same intent is rejected locally at cap.
	before := recCalls.Load()
	payloadD := `{"vulnclass":"XSS","severity":"medium","summary":"case D","evidence":"curl target?q=<script> returned raw script tag vs clean text","intent_id":101}`
	txt, isErr = call(payloadD)
	if !isErr || !strings.Contains(txt, "停止接受 report_finding") || !strings.Contains(txt, "record_fact") || !strings.Contains(txt, "lead") {
		t.Fatalf("expected 2-reject cap block, got %v %s", isErr, txt)
	}
	if recCalls.Load() != before {
		t.Fatalf("cap should not call recorder again")
	}
}

func TestWrapUpDisablesReportFindingAndPromptsMatch(t *testing.T) {
	for _, s := range []*struct {
		name string
		got  []string
	}{
		{"per-run", wrapupSettlement("worker", []string{"Bash", "report_finding"}).DisabledTools},
		{"task-timeout", wrapupSettlementForTask("worker", []string{"Bash", "report_finding"}, true).DisabledTools},
	} {
		hasBash, hasReport := false, false
		for _, toolName := range s.got {
			if toolName == "Bash" {
				hasBash = true
			}
			if toolName == "report_finding" {
				hasReport = true
			}
		}
		if !hasBash || !hasReport {
			t.Fatalf("%s disabled tools missing Bash/report_finding: %v", s.name, s.got)
		}
	}
	for _, tc := range []struct {
		name, body string
	}{
		{"settleWrapUpPrompt", settleWrapUpPrompt},
		{"workerTaskTimeoutDefault", workerTaskTimeoutDefault},
	} {
		for _, want := range []string{"report_finding", "insert_assets", "record_fact", "update_intelligence_status"} {
			if !strings.Contains(tc.body, want) {
				t.Fatalf("%s missing %q: %s", tc.name, want, tc.body)
			}
		}
	}
}

func TestChatAgentRejectsVerifierRole(t *testing.T) {
	c := NewChatAgent(nil, "mock", t.TempDir(), nil, 0)
	_, err := c.Chat(t.Context(), VerifierAgentKey, "conv-1", "hello", 2, 0, false, nil)
	if !errors.Is(err, ErrVerifierInternalOnly) {
		t.Fatalf("expected ErrVerifierInternalOnly, got %v", err)
	}
}

func TestProveGoalRejectsFalsePositiveFinding(t *testing.T) {
	ts := NewToolSet(&db.ExplorationStore{}, "planner")
	ts.proveGoalFn = func(_ context.Context, goalID, evidenceID int64) (bool, int, error) {
		if goalID == 10 && evidenceID == 20 {
			return false, 1, db.ErrFindingFalsePositive
		}
		return true, 1, nil
	}
	res, err := ts.proveGoal().Call(t.Context(), json.RawMessage(`{"goal_id":10,"evidence_id":20}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "false_positive") {
		t.Fatalf("expected false_positive rejection, got isErr=%v text=%s", res.IsError, res.Flatten())
	}
	if ts.GoalMet {
		t.Fatalf("GoalMet must stay false when finding is false_positive")
	}

	// Non-false-positive succeeds and marks GoalMet.
	res, err = ts.proveGoal().Call(t.Context(), json.RawMessage(`{"goal_id":10,"evidence_id":21}`), nil)
	if err != nil || res.IsError || !ts.GoalMet {
		t.Fatalf("expected valid prove_goal success, err=%v isErr=%v goalMet=%v text=%s", err, res.IsError, ts.GoalMet, res.Flatten())
	}
}
