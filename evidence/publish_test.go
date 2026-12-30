package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestPublishSyncedFileAndWriteBody(t *testing.T) {
	dir := t.TempDir()
	store := New(nil, nil, dir)

	payload := []byte("verified evidence response payload with utf8 中文内容\n")
	sum := sha256.Sum256(payload)
	wantHash := hex.EncodeToString(sum[:])

	gotHash, err := store.writeBody(bytes.NewReader(payload), int64(len(payload)), wantHash)
	if err != nil {
		t.Fatalf("writeBody failed: %v", err)
	}
	if gotHash != wantHash {
		t.Fatalf("hash mismatch: got=%s want=%s", gotHash, wantHash)
	}
	dst, err := hashPath(dir, wantHash)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("published blob missing: %v", err)
	}
	if !bytes.Equal(raw, payload) {
		t.Fatalf("published content mismatch: got=%q want=%q", raw, payload)
	}

	// Writing the same body again succeeds idempotently via verification path.
	gotHash2, err := store.writeBody(bytes.NewReader(payload), int64(len(payload)), wantHash)
	if err != nil || gotHash2 != wantHash {
		t.Fatalf("idempotent writeBody failed: hash=%s err=%v", gotHash2, err)
	}

	// Direct publishSyncedFile overwrites an existing target cleanly across platforms.
	src := filepath.Join(dir, "tmp-publish.bin")
	target := filepath.Join(dir, "nested", "published.bin")
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("new-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := publishSyncedFile(src, target); err != nil {
		t.Fatalf("publishSyncedFile replace failed: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "new-content" {
		t.Fatalf("unexpected target content: %q err=%v", got, err)
	}
}
