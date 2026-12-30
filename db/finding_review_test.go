package db

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestIsExternalCheckToolClassification(t *testing.T) {
	external := []string{
		"Bash",
		"WebFetch",
		"shell_open",
		"shell_exec",
		"shell_write",
		"shell_read",
		"mcp__browser__navigate",
		"custom_http_probe",
		"nuclei_script",
	}
	for _, name := range external {
		if !IsExternalCheckTool(name) {
			t.Errorf("expected %q to be classified as an external check tool", name)
		}
	}

	internal := []string{
		"",
		"   ",
		"graph_overview",
		"record_fact",
		"insert_assets",
		"list_assets",
		"report_finding",
		"list_intelligence",
		"get_intelligence",
		"update_intelligence_status",
		"record_intelligence",
		"traffic_search",
		"traffic_get",
		"traffic_blob",
		"Read",
		"Write",
		"Edit",
		"TodoWrite",
		"Skill",
		"Sleep",
		"sleep",
		"TaskList",
		"shell_close",
		"read_activity_detail",
		"submit_finding_verdict",
		"get_finding_case",
	}
	for _, name := range internal {
		if IsExternalCheckTool(name) {
			t.Errorf("expected %q NOT to be classified as an external check tool", name)
		}
	}
}

func TestSliceUTF8ChunkAlignmentAndPaging(t *testing.T) {
	// Mix ASCII and 3-byte CJK + 4-byte emoji characters across the 8192-byte boundary.
	text := strings.Repeat("A", 8190) + "中文测试😀" + strings.Repeat("界", 3000)

	var reconstructed strings.Builder
	offset := 0
	pages := 0
	for {
		chunk, startOffset, total, next, truncated, err := SliceUTF8Chunk(text, offset, MaxActivityDetailReadBytes)
		if err != nil {
			t.Fatalf("page %d at offset %d failed: %v", pages, offset, err)
		}
		if startOffset != offset {
			t.Fatalf("aligned offset %d unexpectedly shifted to %d", offset, startOffset)
		}
		if next-startOffset != len(chunk) {
			t.Fatalf("slice span mismatch: start=%d next=%d len=%d", startOffset, next, len(chunk))
		}
		if total != len(text) {
			t.Fatalf("total mismatch: got=%d want=%d", total, len(text))
		}
		if len(chunk) > MaxActivityDetailReadBytes {
			t.Fatalf("chunk exceeded max bytes: %d", len(chunk))
		}
		if !utf8.ValidString(chunk) {
			t.Fatalf("chunk at offset %d produced invalid UTF-8", offset)
		}
		if truncated && next < total && !utf8.RuneStart(text[next]) {
			t.Fatalf("next_offset %d does not point to a UTF-8 rune start", next)
		}
		reconstructed.WriteString(chunk)
		pages++
		if !truncated {
			if next != total {
				t.Fatalf("final next_offset=%d want=%d", next, total)
			}
			break
		}
		if next <= offset {
			t.Fatalf("non-advancing next_offset=%d from offset=%d", next, offset)
		}
		offset = next
	}
	if pages < 2 {
		t.Fatalf("expected multi-page read, got %d pages", pages)
	}
	if reconstructed.String() != text {
		t.Fatalf("reconstructed text mismatch: got len=%d want len=%d", reconstructed.Len(), len(text))
	}

	// Boundary checks: negative offset and out-of-range offset.
	if _, _, _, _, _, err := SliceUTF8Chunk("abc", -1, 10); err == nil {
		t.Fatal("expected error for negative offset")
	}
	if _, _, _, _, _, err := SliceUTF8Chunk("abc", 4, 10); err == nil {
		t.Fatal("expected error for offset beyond total bytes")
	}
	// Mid-rune offset snaps forward cleanly and reports aligned startOffset.
	chunk, startOffset, _, next, truncated, err := SliceUTF8Chunk("中文", 1, 10)
	if err != nil || chunk != "文" || startOffset != 3 || next != len("中文") || next-startOffset != len(chunk) || truncated {
		t.Fatalf("mid-rune snap unexpected: chunk=%q start=%d next=%d truncated=%v err=%v", chunk, startOffset, next, truncated, err)
	}
	// Mid-4-byte emoji snaps to next rune start (byte 4).
	chunk, startOffset, _, next, truncated, err = SliceUTF8Chunk("😀A", 2, 10)
	if err != nil || chunk != "A" || startOffset != 4 || next != 5 || truncated {
		t.Fatalf("mid-emoji snap unexpected: chunk=%q start=%d next=%d truncated=%v err=%v", chunk, startOffset, next, truncated, err)
	}
	// Mid-rune inside final rune snaps cleanly to EOF.
	chunk, startOffset, total, next, truncated, err := SliceUTF8Chunk("中", 1, 10)
	if err != nil || chunk != "" || startOffset != total || next != total || truncated {
		t.Fatalf("mid-final-rune snap unexpected: chunk=%q start=%d total=%d next=%d truncated=%v err=%v", chunk, startOffset, total, next, truncated, err)
	}
}

func TestFindingReviewActivitiesAndProveGoalFalsePositivePG(t *testing.T) {
	dsn, _, err := DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	ctx := context.Background()
	task1, err := d.CreateTask("finding review db task 1", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task1.ID)
	defer d.DeleteFindingsByTask(task1.ID)

	task2, err := d.CreateTask("finding review db task 2", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task2.ID)

	es1 := d.Exploration(task1.ExplorationID)
	es2 := d.Exploration(task2.ExplorationID)

	intent1, err := es1.AddIntent(map[string]any{"summary": "check endpoint"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	intentOther, err := es1.AddIntent(map[string]any{"summary": "other intent"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	intentTask2, err := es2.AddIntent(map[string]any{"summary": "task 2 intent"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	// Only graph/local tool + failed external check -> HasSuccessfulExternalCheck must be false.
	if _, err := es1.AppendActivity(Activity{NodeID: &intent1, Worker: "work#1", Kind: "tool_result", Tool: "record_fact", IsError: false, Detail: "fact saved"}); err != nil {
		t.Fatal(err)
	}
	if _, err := es1.AppendActivity(Activity{NodeID: &intent1, Worker: "work#1", Kind: "tool_result", Tool: "Bash", ToolUseID: "u-err", IsError: true, Detail: "curl: connection refused"}); err != nil {
		t.Fatal(err)
	}
	if _, err := es1.AppendActivity(Activity{NodeID: &intent1, Worker: FindingVerifierAgentKey, Kind: "tool_result", Tool: "Bash", IsError: false, Detail: "verifier self call"}); err != nil {
		t.Fatal(err)
	}
	ok, err := es1.HasSuccessfulExternalCheck(ctx, intent1)
	if err != nil || ok {
		t.Fatalf("expected no successful external check yet: ok=%v err=%v", ok, err)
	}

	// Add a real external Bash call + long UTF-8 output.
	longUTF8 := strings.Repeat("x", 8190) + "漏洞响应证据🔥" + "TAIL"
	if _, err := es1.AppendActivity(Activity{NodeID: &intent1, Worker: "work#1", Kind: "tool_use", Tool: "Bash", ToolUseID: "u-ok", Detail: `{"command":"curl -s http://target/admin"}`}); err != nil {
		t.Fatal(err)
	}
	okActID, err := es1.AppendActivity(Activity{NodeID: &intent1, Worker: "work#1", Kind: "tool_result", Tool: "Bash", ToolUseID: "u-ok", IsError: false, Detail: longUTF8})
	if err != nil {
		t.Fatal(err)
	}
	otherActID, err := es1.AppendActivity(Activity{NodeID: &intentOther, Worker: "work#2", Kind: "tool_result", Tool: "Bash", IsError: false, Detail: "other intent secret"})
	if err != nil {
		t.Fatal(err)
	}
	task2ActID, err := es2.AppendActivity(Activity{NodeID: &intentTask2, Worker: "work#1", Kind: "tool_result", Tool: "Bash", IsError: false, Detail: "task 2 secret"})
	if err != nil {
		t.Fatal(err)
	}

	ok, err = es1.HasSuccessfulExternalCheck(ctx, intent1)
	if err != nil || !ok {
		t.Fatalf("expected successful external check: ok=%v err=%v", ok, err)
	}

	acts, err := es1.ListIntentExternalActivities(ctx, intent1, 24)
	if err != nil || len(acts) != 2 {
		t.Fatalf("expected 2 external activities (err + ok, excluding record_fact & verifier), got %d err=%v", len(acts), err)
	}
	if acts[1].ResultActivityID != okActID || !strings.Contains(acts[1].Input, "http://target/admin") {
		t.Fatalf("activity pairing failed: %+v", acts[1])
	}

	// ReadIntentActivityDetail enforces UTF-8 pagination and strict exploration+intent isolation.
	p1, err := es1.ReadIntentActivityDetail(ctx, intent1, okActID, 0, MaxActivityDetailReadBytes)
	if err != nil || !p1.Truncated || !utf8.ValidString(p1.Content) || !utf8.RuneStart(longUTF8[p1.NextOffset]) {
		t.Fatalf("page 1 invalid: %+v err=%v", p1, err)
	}
	p2, err := es1.ReadIntentActivityDetail(ctx, intent1, okActID, p1.NextOffset, MaxActivityDetailReadBytes)
	if err != nil || p2.Truncated || p2.Offset != p1.NextOffset || p1.Content+p2.Content != longUTF8 {
		t.Fatalf("page 2 reconstruction failed: %+v err=%v", p2, err)
	}
	// Passing a mid-rune offset inside the first 3-byte CJK char ("漏" starts at byte 8190) returns aligned Offset=8193.
	mid, err := es1.ReadIntentActivityDetail(ctx, intent1, okActID, 8191, MaxActivityDetailReadBytes)
	if err != nil || mid.Offset != 8193 || !strings.HasPrefix(mid.Content, "洞响应证据🔥") {
		t.Fatalf("mid-rune ReadIntentActivityDetail offset not aligned: %+v err=%v", mid, err)
	}
	if _, err := es1.ReadIntentActivityDetail(ctx, intent1, otherActID, 0, MaxActivityDetailReadBytes); !errors.Is(err, ErrActivityNotFound) {
		t.Fatalf("expected cross-intent read blocked, got %v", err)
	}
	if _, err := es1.ReadIntentActivityDetail(ctx, intent1, task2ActID, 0, MaxActivityDetailReadBytes); !errors.Is(err, ErrActivityNotFound) {
		t.Fatalf("expected cross-task read blocked, got %v", err)
	}

	// ProveGoal rejects findings marked false_positive inside a transaction, and succeeds on valid findings.
	goalID, err := es1.AddNode(KindGoal, map[string]any{"text": "prove auth bypass"}, 0, "open", "goals", nil)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := es1.RecordFinding(ctx, RecordFindingInput{
		TaskID:    task1.ID,
		IntentID:  intent1,
		VulnClass: "AuthBypass",
		Severity:  "high",
		Summary:   "Admin panel accessible",
		Evidence:  "curl output proves admin access vs 403 baseline",
		Worker:    "work#1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(rec.FindingID, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	if _, _, err := es1.ProveGoal(ctx, goalID, rec.NodeID); !errors.Is(err, ErrFindingFalsePositive) {
		t.Fatalf("expected false_positive finding rejected by ProveGoal, got %v", err)
	}
	goalNode, err := es1.GetNode(goalID)
	if err != nil || goalNode.State != "open" {
		t.Fatalf("goal state should remain open after false_positive rejection: %+v %v", goalNode, err)
	}

	if _, err := d.SetFindingStatus(rec.FindingID, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	allMet, total, err := es1.ProveGoal(ctx, goalID, rec.NodeID)
	if err != nil || !allMet || total != 1 {
		t.Fatalf("expected confirmed finding to prove goal: allMet=%v total=%d err=%v", allMet, total, err)
	}
}
