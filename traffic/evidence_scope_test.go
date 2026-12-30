package traffic

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func seedScopedExchange(t *testing.T, tr *Traffic, id, host, scope, ownerID string, intentID int64, body []byte, spillResp bool) string {
	t.Helper()
	var respBlob any
	inline := body
	var blobHash string
	if spillResp {
		sum := sha256.Sum256(body)
		blobHash = hex.EncodeToString(sum[:])
		respBlob = blobHash
		blobPath := filepath.Join(tr.dir, "_blobs", "sha256", blobHash[:2], blobHash+".bin")
		if err := os.MkdirAll(filepath.Dir(blobPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(blobPath, body, 0o644); err != nil {
			t.Fatal(err)
		}
		inline = []byte("PREVIEW")
	}
	if _, err := tr.db.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,sandbox_scope,sandbox_owner_id,intent_id)
VALUES(?,?,?,?,?,?,?,?,?,?,'',?,?,?)`,
		id, time.Now().Unix(), host, "GET", "/item", "https://"+host+"/item?id="+id, 200, "text/plain", 0, len(body), scope, ownerID, intentID); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body,resp_blob) VALUES(?,?,?,?,?,?)`,
		id, "GET /item HTTP/1.1\nHost: "+host+"\n", []byte(""), "HTTP 200\nContent-Type: text/plain\n", inline, respBlob); err != nil {
		t.Fatal(err)
	}
	if blobHash != "" {
		if _, err := tr.db.Exec(`INSERT INTO blob_refs(hash,exchange_id) VALUES(?,?)`, blobHash, id); err != nil {
			t.Fatal(err)
		}
	}
	return blobHash
}

func TestScopedTrafficOwnershipAndIntentInclusion(t *testing.T) {
	tr, err := Open(t.TempDir(), ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	hashTask1Intent10 := seedScopedExchange(t, tr, "ex-t1-i10", "app.example.test", "task", "1", 10, []byte("task1-intent10-body"), true)
	seedScopedExchange(t, tr, "ex-t1-i0", "app.example.test", "task", "1", 0, []byte("task1-shared-body"), false)
	seedScopedExchange(t, tr, "ex-t1-i20", "app.example.test", "task", "1", 20, []byte("task1-intent20-body"), false)
	hashTask2 := seedScopedExchange(t, tr, "ex-t2-i10", "app.example.test", "task", "2", 10, []byte("task2-secret-body"), true)
	seedScopedExchange(t, tr, "ex-legacy", "app.example.test", "", "", 0, []byte("legacy-unattributed-body"), false)

	// 1. Page with IntentID + IncludeTaskOnlyIntent includes intent_id=10 and intent_id=0, excludes intent_id=20 and task 2.
	rows, total, err := tr.Page(PageQuery{
		OwnerTaskID:           "1",
		IntentID:              10,
		IncludeTaskOnlyIntent: true,
		RespMin:               -1,
		RespMax:               -1,
	}, 0, 20)
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || len(rows) != 2 {
		t.Fatalf("expected 2 rows (intent 10 + task-only intent 0), got total=%d rows=%+v", total, rows)
	}
	gotIDs := map[string]bool{}
	for _, r := range rows {
		gotIDs[r.ID] = true
	}
	if !gotIDs["ex-t1-i10"] || !gotIDs["ex-t1-i0"] {
		t.Fatalf("unexpected scoped page ids: %+v", gotIDs)
	}

	// Without IncludeTaskOnlyIntent, only intent 10 is returned.
	rowsStrict, totalStrict, err := tr.Page(PageQuery{
		OwnerTaskID: "1",
		IntentID:    10,
		RespMin:     -1,
		RespMax:     -1,
	}, 0, 20)
	if err != nil || totalStrict != 1 || len(rowsStrict) != 1 || rowsStrict[0].ID != "ex-t1-i10" {
		t.Fatalf("strict intent query mismatch: total=%d rows=%+v err=%v", totalStrict, rowsStrict, err)
	}

	// Without IntentID, all exchanges for task 1 are returned (not task 2).
	rowsTask, totalTask, err := tr.Page(PageQuery{
		OwnerTaskID: "1",
		RespMin:     -1,
		RespMax:     -1,
	}, 0, 20)
	if err != nil || totalTask != 3 || len(rowsTask) != 3 {
		t.Fatalf("task-wide query mismatch: total=%d rows=%+v err=%v", totalTask, rowsTask, err)
	}

	// 2. Locked GetScoped & ReadScopedEvidence enforce task and intent isolation.
	scopeIntent10 := EvidenceScope{
		TaskID:                "1",
		Hosts:                 []string{"app.example.test"},
		IntentID:              10,
		IncludeTaskOnlyIntent: true,
	}
	if _, resp, _, err := tr.GetScoped(context.Background(), "ex-t1-i10", scopeIntent10); err != nil || resp == "" {
		t.Fatalf("expected ex-t1-i10 allowed: err=%v", err)
	}
	if _, resp, _, err := tr.GetScoped(context.Background(), "ex-t1-i0", scopeIntent10); err != nil || resp == "" {
		t.Fatalf("expected ex-t1-i0 allowed: err=%v", err)
	}
	if _, _, _, err := tr.GetScoped(context.Background(), "ex-t1-i20", scopeIntent10); !errors.Is(err, ErrTrafficScopeDenied) {
		t.Fatalf("expected ex-t1-i20 denied, got %v", err)
	}
	if _, _, _, err := tr.GetScoped(context.Background(), "ex-t2-i10", scopeIntent10); !errors.Is(err, ErrTrafficScopeDenied) {
		t.Fatalf("expected cross-task ex-t2-i10 denied even on same host, got %v", err)
	}
	if err := tr.ReadScopedEvidence(context.Background(), []string{"ex-t2-i10"}, scopeIntent10, func(EvidenceExchange) error {
		t.Fatal("callback must not run for cross-task traffic")
		return nil
	}); !errors.Is(err, ErrTrafficScopeDenied) {
		t.Fatalf("expected ReadScopedEvidence cross-task denial, got %v", err)
	}
	// Legacy unattributed row on matching host is allowed when Hosts includes it, denied when Hosts doesn't.
	if _, _, _, err := tr.GetScoped(context.Background(), "ex-legacy", scopeIntent10); err != nil {
		t.Fatalf("expected legacy host-matched exchange allowed: %v", err)
	}
	scopeNoHost := EvidenceScope{TaskID: "1", IntentID: 10, IncludeTaskOnlyIntent: true}
	if _, _, _, err := tr.GetScoped(context.Background(), "ex-legacy", scopeNoHost); !errors.Is(err, ErrTrafficScopeDenied) {
		t.Fatalf("expected legacy exchange denied without matching Hosts, got %v", err)
	}

	// 3. BlobRangeScoped enforces scope under wmu and classifies active-session vs historical responses.
	data, totalBytes, info, err := tr.BlobRangeScoped(context.Background(), hashTask1Intent10, 0, 1024, scopeIntent10)
	if err != nil || string(data) != "task1-intent10-body" || totalBytes != int64(len("task1-intent10-body")) || !info.IsResponse || info.IsCurrentSessionResponse {
		t.Fatalf("expected in-scope historical response blob read: data=%q total=%d info=%+v err=%v", data, totalBytes, info, err)
	}
	if _, _, _, err := tr.BlobRangeScoped(context.Background(), hashTask2, 0, 1024, scopeIntent10); !errors.Is(err, ErrTrafficScopeDenied) {
		t.Fatalf("expected cross-task blob denied, got %v", err)
	}

	// 4. Session classification rules for active verifier capture vs historical traffic.
	const verifySID = "verify-t1-i10-deadbeef"
	startedAt := time.Now().Unix()
	insertSessionBlob := func(id, sid string, ts int64, body []byte) string {
		t.Helper()
		sum := sha256.Sum256(body)
		h := hex.EncodeToString(sum[:])
		p := filepath.Join(tr.dir, "_blobs", "sha256", h[:2], h+".bin")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, body, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.db.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,sandbox_scope,sandbox_owner_id,session_id,intent_id)
VALUES(?,?,?,?,?,?,?,?,?,?,'','task','1',?,10)`,
			id, ts, "app.example.test", "GET", "/probe", "https://app.example.test/probe?id="+id, 200, "text/plain", 0, len(body), sid); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.db.Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body,resp_blob) VALUES(?,?,?,?,?,?)`,
			id, "GET /probe HTTP/1.1\n", []byte(""), "HTTP/1.1 200 OK\n", []byte("PREVIEW"), h); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.db.Exec(`INSERT INTO blob_refs(hash,exchange_id) VALUES(?,?)`, h, id); err != nil {
			t.Fatal(err)
		}
		return h
	}

	hashActiveSID := insertSessionBlob("ex-verify-sid", verifySID, startedAt-5, []byte("fresh-by-sid"))
	hashOtherSID := insertSessionBlob("ex-other-sid", "exp1-worker-i10", startedAt+5, []byte("other-session-newer"))
	hashTransparentFresh := insertSessionBlob("ex-trans-fresh", "", startedAt+1, []byte("fresh-transparent"))
	hashTransparentOld := insertSessionBlob("ex-trans-old", "", startedAt-10, []byte("old-transparent"))

	activeScope := EvidenceScope{
		TaskID:                "1",
		IntentID:              10,
		IncludeTaskOnlyIntent: true,
		VerifySessionID:       verifySID,
		VerifyStartedAt:       startedAt,
	}
	for _, tc := range []struct {
		name      string
		hash      string
		wantFresh bool
	}{
		{"matching_session_id", hashActiveSID, true},
		{"different_nonempty_session_id_even_if_newer", hashOtherSID, false},
		{"transparent_no_sid_after_start", hashTransparentFresh, true},
		{"transparent_no_sid_before_start", hashTransparentOld, false},
	} {
		_, _, blobInfo, err := tr.BlobRangeScoped(context.Background(), tc.hash, 0, 1024, activeScope)
		if err != nil {
			t.Fatalf("%s: BlobRangeScoped failed: %v", tc.name, err)
		}
		if !blobInfo.IsResponse || blobInfo.IsCurrentSessionResponse != tc.wantFresh {
			t.Fatalf("%s: got info=%+v want IsResponse=true IsCurrentSessionResponse=%v", tc.name, blobInfo, tc.wantFresh)
		}
	}
}
