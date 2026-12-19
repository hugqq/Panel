package files

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"panel/internal/store"
	"panel/internal/vault"
)

func openTestFilesManager(t *testing.T) (*Manager, string) {
	t.Helper()
	t.Setenv("PANEL_INIT_PASS", "FilesTest123!")
	dir := t.TempDir()
	v, err := vault.LoadOrInit(dir)
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	st, err := store.Open(dir, v)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return NewManager(st), dir
}

func TestFilesOperationsAndZipSlip(t *testing.T) {
	fm, root := openTestFilesManager(t)
	work := filepath.Join(root, "work")
	if err := fm.Mkdir(work, false); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}

	hiddenFile := filepath.Join(work, ".secret")
	if err := fm.WriteText(hiddenFile, "hidden", "admin"); err != nil {
		t.Fatalf("WriteText hidden: %v", err)
	}
	mainFile := filepath.Join(work, "hello.txt")
	if err := fm.WriteText(mainFile, "hello panel", "admin"); err != nil {
		t.Fatalf("WriteText main: %v", err)
	}

	got, err := fm.ReadText(mainFile)
	if err != nil || got != "hello panel" {
		t.Fatalf("ReadText: got %q err=%v", got, err)
	}

	noHidden, err := fm.List(work, false)
	if err != nil || len(noHidden) != 1 || noHidden[0].Name != "hello.txt" {
		t.Fatalf("List(false) unexpected: %+v err=%v", noHidden, err)
	}
	withHidden, err := fm.List(work, true)
	if err != nil || len(withHidden) != 2 {
		t.Fatalf("List(true) expected 2 entries, got %+v err=%v", withHidden, err)
	}

	sum, err := fm.Checksum(mainFile)
	if err != nil {
		t.Fatalf("Checksum: %v", err)
	}
	wantSum := sha256.Sum256([]byte("hello panel"))
	if sum != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("Checksum mismatch: got %s", sum)
	}

	copied := filepath.Join(work, "hello-copy.txt")
	if err := fm.Copy(mainFile, copied); err != nil {
		t.Fatalf("Copy: %v", err)
	}
	if err := fm.Delete([]string{copied}, false, "admin"); err != nil {
		t.Fatalf("Delete to trash: %v", err)
	}
	if _, statErr := os.Stat(copied); !os.IsNotExist(statErr) {
		t.Fatalf("expected deleted file moved to trash")
	}
	trash, err := fm.ListTrash()
	if err != nil || len(trash) != 1 {
		t.Fatalf("ListTrash expected 1, got %+v err=%v", trash, err)
	}
	if err := fm.RestoreTrash(trash[0].ID); err != nil {
		t.Fatalf("RestoreTrash: %v", err)
	}
	if _, statErr := os.Stat(copied); statErr != nil {
		t.Fatalf("expected file restored from trash: %v", statErr)
	}

	// Build a zip containing a zip-slip traversal entry and verify Extract ignores it
	zipPath := filepath.Join(root, "slip.zip")
	zf, err := os.Create(zipPath)
	if err != nil {
		t.Fatalf("create zip: %v", err)
	}
	zw := zip.NewWriter(zf)
	w1, _ := zw.Create("../escaped.txt")
	_, _ = w1.Write([]byte("evil"))
	w2, _ := zw.Create("safe.txt")
	_, _ = w2.Write([]byte("ok"))
	_ = zw.Close()
	_ = zf.Close()

	extDir := filepath.Join(work, "extracted")
	if err := fm.Extract(zipPath, extDir); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if _, err := os.Stat(filepath.Join(work, "escaped.txt")); !os.IsNotExist(err) {
		t.Fatalf("zip-slip entry escaped destination directory!")
	}
	if b, err := os.ReadFile(filepath.Join(extDir, "safe.txt")); err != nil || string(b) != "ok" {
		t.Fatalf("expected safe.txt extracted, got err=%v", err)
	}
}

func TestFilesSiblingPrefixZipSlipAndTrashOverwrite(t *testing.T) {
	fm, root := openTestFilesManager(t)
	work := filepath.Join(root, "work2")
	if err := fm.Mkdir(work, false); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}

	// Sibling-prefix traversal: ../extracted-evil/x.txt must not escape into extracted-evil sibling dir
	zipPath := filepath.Join(root, "sibling.zip")
	zf, err := os.Create(zipPath)
	if err != nil {
		t.Fatalf("create zip: %v", err)
	}
	zw := zip.NewWriter(zf)
	wSibling, _ := zw.Create("../extracted-evil/x.txt")
	_, _ = wSibling.Write([]byte("sibling-evil"))
	hdr := &zip.FileHeader{Name: "sym.txt", Method: zip.Deflate}
	hdr.SetMode(os.ModeSymlink | 0o777)
	wSym, _ := zw.CreateHeader(hdr)
	_, _ = wSym.Write([]byte("/etc/passwd"))
	wOk, _ := zw.Create("clean.txt")
	_, _ = wOk.Write([]byte("clean"))
	_ = zw.Close()
	_ = zf.Close()

	extDir := filepath.Join(work, "extracted")
	if err := fm.Extract(zipPath, extDir); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if _, err := os.Stat(filepath.Join(work, "extracted-evil", "x.txt")); !os.IsNotExist(err) {
		t.Fatalf("sibling-prefix zip-slip escaped into %s", filepath.Join(work, "extracted-evil"))
	}
	if _, err := os.Lstat(filepath.Join(extDir, "sym.txt")); !os.IsNotExist(err) {
		t.Fatalf("symlink entry should have been skipped during zip extraction")
	}
	if b, err := os.ReadFile(filepath.Join(extDir, "clean.txt")); err != nil || string(b) != "clean" {
		t.Fatalf("expected clean.txt extracted, got err=%v", err)
	}

	// Trash restore overwrite guard
	target := filepath.Join(work, "restore_me.txt")
	if err := fm.WriteText(target, "v1", "admin"); err != nil {
		t.Fatalf("WriteText v1: %v", err)
	}
	if err := fm.Delete([]string{target}, false, "admin"); err != nil {
		t.Fatalf("Delete to trash: %v", err)
	}
	if err := fm.WriteText(target, "v2", "admin"); err != nil {
		t.Fatalf("WriteText v2: %v", err)
	}
	trash, _ := fm.ListTrash()
	if len(trash) != 1 {
		t.Fatalf("expected 1 trash item, got %d", len(trash))
	}
	if err := fm.RestoreTrashWithOpt(trash[0].ID, false); err == nil {
		t.Fatalf("expected RestoreTrashWithOpt(false) to reject overwriting existing destination")
	}
	if err := fm.RestoreTrashWithOpt(trash[0].ID, true); err != nil {
		t.Fatalf("RestoreTrashWithOpt(true): %v", err)
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "v1" {
		t.Fatalf("expected restored v1 content, got %q err=%v", string(b), err)
	}
}
