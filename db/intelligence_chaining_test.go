package db

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestApplyIntelligenceStatusUpdateValidationAndEvidenceMerge(t *testing.T) {
	baseCred := &Intelligence{
		ID:     1,
		TaskID: 10,
		IntelligenceInput: IntelligenceInput{
			Kind:       "credential",
			Title:      "API Key",
			Content:    `{"token":"fixture-tok"}`,
			Evidence:   "discovered in app.js line 12",
			Confidence: "inferred",
			Status:     "unverified",
		},
	}

	// 1. Invalid status for kind rejected.
	if _, _, _, err := ApplyIntelligenceStatusUpdate(baseCred, IntelligenceStatusUpdate{Status: "confirmed", Evidence: "ok"}); !errors.Is(err, ErrIntelligenceInvalid) {
		t.Fatalf("expected ErrIntelligenceInvalid for invalid credential status, got %v", err)
	}

	// 2. Invalid confidence rejected.
	if _, _, _, err := ApplyIntelligenceStatusUpdate(baseCred, IntelligenceStatusUpdate{Status: "invalid", Confidence: "guess"}); !errors.Is(err, ErrIntelligenceInvalid) {
		t.Fatalf("expected ErrIntelligenceInvalid for bad confidence, got %v", err)
	}

	// 3. credential -> verified requires non-empty evidence.
	if _, _, _, err := ApplyIntelligenceStatusUpdate(baseCred, IntelligenceStatusUpdate{Status: "verified"}); !errors.Is(err, ErrIntelligenceInvalid) {
		t.Fatalf("expected ErrIntelligenceInvalid for verified without evidence, got %v", err)
	}

	// 4. credential -> verified forbids confidence=inferred.
	if _, _, _, err := ApplyIntelligenceStatusUpdate(baseCred, IntelligenceStatusUpdate{Status: "verified", Evidence: "HTTP 200 /me", Confidence: "inferred"}); !errors.Is(err, ErrIntelligenceInvalid) {
		t.Fatalf("expected ErrIntelligenceInvalid for verified with inferred confidence, got %v", err)
	}

	// 5. credential -> verified with evidence elevates confidence to observed and appends evidence.
	st, ev, conf, err := ApplyIntelligenceStatusUpdate(baseCred, IntelligenceStatusUpdate{Status: "verified", Evidence: "curl /v1/me -> 200 user=ops"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if st != "verified" || conf != "observed" {
		t.Fatalf("got status=%q conf=%q, want verified/observed", st, conf)
	}
	if !strings.Contains(ev, "discovered in app.js line 12") || !strings.Contains(ev, "curl /v1/me -> 200 user=ops") {
		t.Fatalf("merged evidence lost discovery or verification part: %q", ev)
	}

	// 6. sensitive_data -> confirmed enforces same non-empty evidence & non-inferred rules.
	baseSensitive := &Intelligence{
		ID:     2,
		TaskID: 10,
		IntelligenceInput: IntelligenceInput{
			Kind:       "sensitive_data",
			Title:      "Backup dump",
			Content:    "sample rows",
			Evidence:   "GET /backup.csv",
			Confidence: "inferred",
			Status:     "suspected",
		},
	}
	if _, _, _, err := ApplyIntelligenceStatusUpdate(baseSensitive, IntelligenceStatusUpdate{Status: "confirmed"}); !errors.Is(err, ErrIntelligenceInvalid) {
		t.Fatalf("expected ErrIntelligenceInvalid for confirmed without evidence, got %v", err)
	}
	if _, _, _, err := ApplyIntelligenceStatusUpdate(baseSensitive, IntelligenceStatusUpdate{Status: "confirmed", Evidence: "checked rows", Confidence: "inferred"}); !errors.Is(err, ErrIntelligenceInvalid) {
		t.Fatalf("expected ErrIntelligenceInvalid for confirmed with inferred, got %v", err)
	}
	st, ev, conf, err = ApplyIntelligenceStatusUpdate(baseSensitive, IntelligenceStatusUpdate{Status: "confirmed", Evidence: "verified 200 valid rows"})
	if err != nil || st != "confirmed" || conf != "observed" || !strings.Contains(ev, "GET /backup.csv") || !strings.Contains(ev, "verified 200 valid rows") {
		t.Fatalf("unexpected confirmed result: st=%q conf=%q ev=%q err=%v", st, conf, ev, err)
	}

	// 7. Evidence merge enforces <= 8192 bytes and UTF-8 safety while keeping both ends.
	longItem := &Intelligence{
		ID:     3,
		TaskID: 10,
		IntelligenceInput: IntelligenceInput{
			Kind:       "credential",
			Title:      "Long evidence",
			Content:    "{}",
			Evidence:   "ORIGIN_PREFIX:" + strings.Repeat("原", 2400),
			Confidence: "observed",
			Status:     "unverified",
		},
	}
	_, merged, _, err := ApplyIntelligenceStatusUpdate(longItem, IntelligenceStatusUpdate{
		Status:   "verified",
		Evidence: "VERIFY_PREFIX:" + strings.Repeat("验", 2000),
	})
	if err != nil {
		t.Fatalf("unexpected merge error: %v", err)
	}
	if len(merged) > maxIntelligenceEvidenceBytes {
		t.Fatalf("merged evidence exceeded %d bytes: %d", maxIntelligenceEvidenceBytes, len(merged))
	}
	if !utf8.ValidString(merged) {
		t.Fatal("merged evidence is not valid UTF-8")
	}
	if !strings.HasPrefix(merged, "ORIGIN_PREFIX:") || !strings.Contains(merged, "VERIFY_PREFIX:") {
		t.Fatalf("merged evidence failed to preserve both original and verification prefixes: %q", merged[:120])
	}

	// 8. Non-confirming status allows empty evidence and keeps original evidence.
	st, ev, conf, err = ApplyIntelligenceStatusUpdate(baseCred, IntelligenceStatusUpdate{Status: "invalid"})
	if err != nil || st != "invalid" || ev != baseCred.Evidence || conf != "inferred" {
		t.Fatalf("invalid transition failed: st=%q ev=%q conf=%q err=%v", st, ev, conf, err)
	}
}

func TestIntelligenceTaskScopeQueriesStatusUpdateAndOverview(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	grandparent, err := d.CreateTask("intel grandparent", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(grandparent.ID)

	source, err := d.CreateTask("intel source", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(source.ID)

	child, err := d.CreateTask("intel child", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(child.ID)

	unrelated, err := d.CreateTask("intel unrelated", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(unrelated.ID)

	deletedSrc, err := d.CreateTask("intel deleted source", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(deletedSrc.ID)

	// Wire direct relations: grandparent -> source -> child, and deletedSrc -> child.
	for _, rel := range [][2]int64{{source.ID, grandparent.ID}, {child.ID, source.ID}, {child.ID, deletedSrc.ID}} {
		if _, err := d.Exec(`INSERT INTO task_relations(task_id,source_task_id) VALUES($1,$2)`, rel[0], rel[1]); err != nil {
			t.Fatal(err)
		}
	}

	gpItem, err := d.RecordIntelligence(t.Context(), grandparent.ID, 0, "qa", IntelligenceInput{
		Kind: "credential", Title: "gp key", Content: `{"token":"gp-secret"}`, Evidence: "gp", Confidence: "observed",
	})
	if err != nil || !gpItem.Created {
		t.Fatalf("gp record: %+v %v", gpItem, err)
	}
	srcItem, err := d.RecordIntelligence(t.Context(), source.ID, 0, "qa", IntelligenceInput{
		Kind: "credential", Title: "src key", Content: `{"token":"src-secret"}`, Evidence: "src", Confidence: "observed",
	})
	if err != nil || !srcItem.Created {
		t.Fatalf("src record: %+v %v", srcItem, err)
	}
	// Duplicate write must report Created=false.
	srcDup, err := d.RecordIntelligence(t.Context(), source.ID, 0, "qa", IntelligenceInput{
		Kind: "credential", Title: "src key dup", Content: `{"token":"src-secret"}`, Evidence: "src2", Confidence: "observed",
	})
	if err != nil || srcDup.ID != srcItem.ID || srcDup.Created {
		t.Fatalf("expected dedup Created=false, got %+v %v", srcDup, err)
	}
	ownItem, err := d.RecordIntelligence(t.Context(), child.ID, 0, "qa", IntelligenceInput{
		Kind: "credential", Title: "child key", Content: `{"token":"child-secret"}`, Evidence: "found in bundle.js", Confidence: "inferred",
	})
	if err != nil || !ownItem.Created {
		t.Fatalf("child record: %+v %v", ownItem, err)
	}
	unrelItem, err := d.RecordIntelligence(t.Context(), unrelated.ID, 0, "qa", IntelligenceInput{
		Kind: "credential", Title: "unrelated key", Content: `{"token":"unrel-secret"}`, Evidence: "u", Confidence: "observed",
	})
	if err != nil {
		t.Fatal(err)
	}
	delItem, err := d.RecordIntelligence(t.Context(), deletedSrc.ID, 0, "qa", IntelligenceInput{
		Kind: "lead", Title: "deleted src lead", Content: "/internal", Evidence: "d", Confidence: "observed",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteTask(deletedSrc.ID); err != nil {
		t.Fatal(err)
	}

	// Single scoped reads: own + direct source succeed; grandparent, unrelated, deleted source rejected.
	gotOwn, err := d.GetIntelligenceInTaskScope(t.Context(), child.ID, ownItem.ID)
	if err != nil || gotOwn.Inherited || gotOwn.ID != ownItem.ID {
		t.Fatalf("own read failed: %+v %v", gotOwn, err)
	}
	gotSrc, err := d.GetIntelligenceInTaskScope(t.Context(), child.ID, srcItem.ID)
	if err != nil || !gotSrc.Inherited || gotSrc.TaskID != source.ID {
		t.Fatalf("inherited read failed: %+v %v", gotSrc, err)
	}
	for _, blockedID := range []int64{gpItem.ID, unrelItem.ID, delItem.ID} {
		if got, err := d.GetIntelligenceInTaskScope(t.Context(), child.ID, blockedID); !errors.Is(err, ErrIntelligenceNotFound) {
			t.Fatalf("expected ErrIntelligenceNotFound for id=%d, got %+v %v", blockedID, got, err)
		}
	}

	// Batch scoped reads preserve deduped order and filter out-of-scope IDs.
	batch, err := d.GetIntelligenceByIDsInTaskScope(t.Context(), child.ID, []int64{srcItem.ID, ownItem.ID, srcItem.ID, unrelItem.ID, gpItem.ID, delItem.ID})
	if err != nil || len(batch) != 2 || batch[0].ID != srcItem.ID || !batch[0].Inherited || batch[1].ID != ownItem.ID || batch[1].Inherited {
		t.Fatalf("batch read mismatch: %+v %v", batch, err)
	}

	// Status update: inherited is read-only; unrelated is NotFound; own enforces evidence/confidence rules.
	if _, err := d.UpdateIntelligenceStatusWithEvidence(t.Context(), child.ID, srcItem.ID, IntelligenceStatusUpdate{Status: "invalid", Evidence: "nope"}); !errors.Is(err, ErrIntelligenceReadOnly) {
		t.Fatalf("expected ErrIntelligenceReadOnly on inherited item, got %v", err)
	}
	if _, err := d.UpdateIntelligenceStatusWithEvidence(t.Context(), child.ID, unrelItem.ID, IntelligenceStatusUpdate{Status: "invalid", Evidence: "nope"}); !errors.Is(err, ErrIntelligenceNotFound) {
		t.Fatalf("expected ErrIntelligenceNotFound on unrelated item, got %v", err)
	}
	if _, err := d.UpdateIntelligenceStatusWithEvidence(t.Context(), child.ID, ownItem.ID, IntelligenceStatusUpdate{Status: "verified"}); !errors.Is(err, ErrIntelligenceInvalid) {
		t.Fatalf("expected ErrIntelligenceInvalid for empty evidence, got %v", err)
	}
	if _, err := d.UpdateIntelligenceStatusWithEvidence(t.Context(), child.ID, ownItem.ID, IntelligenceStatusUpdate{Status: "verified", Evidence: "200 OK", Confidence: "inferred"}); !errors.Is(err, ErrIntelligenceInvalid) {
		t.Fatalf("expected ErrIntelligenceInvalid for inferred verified, got %v", err)
	}
	updated, err := d.UpdateIntelligenceStatusWithEvidence(t.Context(), child.ID, ownItem.ID, IntelligenceStatusUpdate{Status: "verified", Evidence: "GET /me -> 200 admin"})
	if err != nil {
		t.Fatalf("verified update failed: %v", err)
	}
	if updated.Status != "verified" || updated.PrevStatus != "unverified" || updated.Confidence != "observed" ||
		!strings.Contains(updated.Evidence, "found in bundle.js") || !strings.Contains(updated.Evidence, "GET /me -> 200 admin") {
		t.Fatalf("unexpected updated item: %+v", updated)
	}

	// Overview prioritization: 25 dismissed/invalid items must NOT crowd out active unverified/verified/pending items.
	for i := range 25 {
		_, err := d.RecordIntelligence(t.Context(), child.ID, 0, "qa", IntelligenceInput{
			Kind: "lead", Title: fmt.Sprintf("dismissed lead %d", i), Content: fmt.Sprintf("/old-%d", i),
			Evidence: "checked", Confidence: "observed", Status: "dismissed",
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	ov, err := d.IntelligenceOverviewInTaskScope(t.Context(), child.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if ov.Total != 27 || ov.OpenCounts["credential:unverified"] != 1 || ov.OpenCounts["credential:verified"] != 1 {
		t.Fatalf("unexpected overview counts: total=%d counts=%v open=%v", ov.Total, ov.Counts, ov.OpenCounts)
	}
	if len(ov.Items) != 10 || ov.Items[0].ID != srcItem.ID || ov.Items[1].ID != ownItem.ID {
		t.Fatalf("priority order broken: first two=%v,%v want %d,%d", ov.Items[0].ID, ov.Items[1].ID, srcItem.ID, ownItem.ID)
	}

	// Deleted requesting task cannot read inherited items via Get, List, or Overview.
	if err := d.DeleteTask(child.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetIntelligenceInTaskScope(t.Context(), child.ID, srcItem.ID); !errors.Is(err, ErrIntelligenceNotFound) {
		t.Fatalf("deleted requesting task read inherited item: %v", err)
	}
	if page, err := d.ListIntelligence(t.Context(), IntelligenceFilter{TaskID: child.ID}); err != nil || page.Total != 0 || len(page.Items) != 0 || page.Counts["credential"] != 0 {
		t.Fatalf("deleted requesting task listed inherited items: %+v %v", page, err)
	}
	if ovDel, err := d.IntelligenceOverviewInTaskScope(t.Context(), child.ID, 10); err != nil || ovDel.Total != 0 || len(ovDel.Items) != 0 {
		t.Fatalf("deleted requesting task saw overview items: %+v %v", ovDel, err)
	}
}

func TestIntentParentNodesFiltersOriginAndSupportsInheritedSources(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	source, err := d.CreateTask("parent source", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(source.ID)

	child, err := d.CreateTask("parent child", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(child.ID)

	if _, err := d.Exec(`INSERT INTO task_relations(task_id,source_task_id) VALUES($1,$2)`, child.ID, source.ID); err != nil {
		t.Fatal(err)
	}

	srcStore := d.Exploration(source.ExplorationID)
	childStore := d.Exploration(child.ExplorationID)

	srcFactID, err := srcStore.AddNode(KindFact, map[string]any{"summary": "inherited fact", "detail": "token found in JS"}, 5, "confirmed", "qa", nil)
	if err != nil {
		t.Fatal(err)
	}
	originID, err := childStore.OriginFactID()
	if err != nil || originID <= 0 {
		t.Fatalf("origin fact missing: %d %v", originID, err)
	}
	localFactID, err := childStore.AddNode(KindFact, map[string]any{"summary": "local fact", "detail": "admin portal at /ops"}, 5, "confirmed", "qa", nil)
	if err != nil {
		t.Fatal(err)
	}
	localFindingID, err := childStore.AddNode(KindFinding, map[string]any{"summary": "local finding", "vulnclass": "SSRF"}, 5, "confirmed", "qa", nil)
	if err != nil {
		t.Fatal(err)
	}
	hintID, err := childStore.AddNode(KindHint, map[string]any{"text": "some hint"}, 0, "active", "human", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Intent linked only to origin fact -> returns empty.
	topIntent, err := childStore.AddIntent(map[string]any{"summary": "top level"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	_ = childStore.Link(originID, RelDerivedFrom, topIntent)
	parents, err := childStore.IntentParentNodes(topIntent)
	if err != nil || len(parents) != 0 {
		t.Fatalf("origin fact should be filtered out, got %+v %v", parents, err)
	}

	// Intent linked to origin + local fact + local finding + inherited fact + hint.
	comboIntent, err := childStore.AddIntent(map[string]any{"summary": "combo intent"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	for _, src := range []int64{originID, localFactID, localFindingID, srcFactID, hintID} {
		if err := childStore.Link(src, RelDerivedFrom, comboIntent); err != nil {
			t.Fatal(err)
		}
	}
	parents, err = childStore.IntentParentNodes(comboIntent)
	if err != nil {
		t.Fatal(err)
	}
	if len(parents) != 3 {
		t.Fatalf("want 3 parent nodes (local fact, local finding, inherited fact), got %d: %+v", len(parents), parents)
	}
	gotByID := map[int64]*Node{}
	for _, p := range parents {
		gotByID[p.ID] = p
	}
	if gotByID[localFactID] == nil || gotByID[localFactID].Inherited {
		t.Fatalf("missing local fact: %+v", gotByID[localFactID])
	}
	if gotByID[localFindingID] == nil || gotByID[localFindingID].Kind != KindFinding {
		t.Fatalf("missing local finding: %+v", gotByID[localFindingID])
	}
	if gotByID[srcFactID] == nil || !gotByID[srcFactID].Inherited || gotByID[srcFactID].SourceTaskID != source.ID {
		t.Fatalf("missing or untagged inherited fact: %+v", gotByID[srcFactID])
	}
}
