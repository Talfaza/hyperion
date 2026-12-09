package watch

import (
	"bytes"
	"crypto/sha256"
	"io/fs"
	"os"
	"strings"
	"testing"
)

// memStore is an in-memory stateStore.
type memStore map[string][]byte

func (m memStore) ReadFile(name string, max int64) ([]byte, error) {
	d, ok := m[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return d, nil
}

func (m memStore) WriteFile(name string, data []byte) error {
	m[name] = bytes.Clone(data)
	return nil
}

// restart simulates watch stopping and starting again with the same state:
// same key, fresh snapshot, offline changes computed against what was saved.
func restart(t *testing.T, store memStore, roots []string) (*Baseline, []Event) {
	t.Helper()
	key, err := loadOrCreateKey(store)
	if err != nil {
		t.Fatal(err)
	}
	red, err := NewRedactorWithKey(key)
	if err != nil {
		t.Fatal(err)
	}
	b := Snapshot(roots, DefaultLimits, red, nil)
	saved, err := loadSaved(store)
	if err != nil {
		t.Fatal(err)
	}
	changes := b.OfflineChanges(saved, roots, t0)
	if err := b.Save(store, roots, t0); err != nil {
		t.Fatal(err)
	}
	return b, changes
}

func byPath(es []Event) map[string]Event {
	m := map[string]Event{}
	for _, e := range es {
		m[e.Path] = e
	}
	return m
}

func TestOfflineChanges(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/sshd_config", "Port 22\nPasswordAuthentication no\n")
	write(t, root+"/app.conf", "user = app\ndb_password = hunter2xyz\n")
	write(t, root+"/hosts", "127.0.0.1 localhost\n")
	write(t, root+"/shadow", "root:$6$a:1::::::\n")
	write(t, root+"/old.conf", "bye\n")
	store := memStore{}
	roots := []string{root}

	if _, first := restart(t, store, roots); len(first) != 0 {
		t.Fatalf("first start reported %d offline changes, want none: %+v", len(first), first)
	}

	// While watch is stopped:
	write(t, root+"/sshd_config", "Port 22\nPasswordAuthentication yes\n")
	write(t, root+"/app.conf", "user = app\ndb_password = rotated9abc\n")
	write(t, root+"/shadow", "root:$6$b:1::::::\n")
	if err := os.Chmod(root+"/hosts", 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(root + "/old.conf"); err != nil {
		t.Fatal(err)
	}
	write(t, root+"/new.conf", "hello\n")

	_, changes := restart(t, store, roots)
	got := byPath(changes)
	if len(changes) != 6 {
		t.Errorf("got %d offline changes, want 6: %+v", len(changes), changes)
	}
	for _, e := range changes {
		if !e.Offline || !e.NotBefore.Equal(t0) || e.PID != 0 || e.Comm != "" {
			t.Errorf("%s: offline %v, not before %v, pid %d, comm %q", e.Path, e.Offline, e.NotBefore, e.PID, e.Comm)
		}
	}
	if e := got[root+"/sshd_config"]; e.Op != OpWrite || !strings.Contains(e.Diff, "-PasswordAuthentication no\n+PasswordAuthentication yes\n") {
		t.Errorf("sshd_config: %s %q", e.Op, e.Diff)
	}
	if e := got[root+"/app.conf"]; e.Op != OpWrite || !strings.Contains(e.Diff, "-db_password = [REDACTED:") || !strings.Contains(e.Diff, "+db_password = [REDACTED:") {
		t.Errorf("app.conf: %s %q", e.Op, e.Diff)
	}
	if e := got[root+"/shadow"]; e.Op != OpWrite || e.Diff != "" || e.DiffNote != NoteSensitive {
		t.Errorf("shadow: %s diff %q note %q", e.Op, e.Diff, e.DiffNote)
	}
	if e := got[root+"/hosts"]; e.Op != OpChmod || e.Mode == nil || *e.Mode != 0o666 || e.Diff != "" {
		t.Errorf("hosts: %s mode %v", e.Op, e.Mode)
	}
	if e := got[root+"/old.conf"]; e.Op != OpDelete || e.Diff != "@@ -1 +0,0 @@\n-bye\n" {
		t.Errorf("old.conf: %s %q", e.Op, e.Diff)
	}
	if e := got[root+"/new.conf"]; e.Op != OpCreate || e.Diff != "@@ -0,0 +1 @@\n+hello\n" {
		t.Errorf("new.conf: %s %q", e.Op, e.Diff)
	}

	// Nothing changed since: a third start is quiet.
	if _, again := restart(t, store, roots); len(again) != 0 {
		t.Errorf("unchanged restart reported %+v", again)
	}
}

// The saved state never holds a secret, and its hashes are keyed.
func TestSavedStateHasNoSecrets(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/app.conf", "db_password = hunter2xyz\ntoken: ghp_0123456789abcdefghijABCDEFGHIJ012345\n")
	write(t, root+"/pin", "4821\n")
	write(t, root+"/shadow", "root:$6$saltsalt$hashhashhashhash:1::::::\n")
	store := memStore{}
	restart(t, store, []string{root})
	saved := store[stateBaselineFile]
	for _, secret := range []string{"hunter2xyz", "ghp_0123456789", "hashhashhash", "saltsalt"} {
		if bytes.Contains(saved, []byte(secret)) {
			t.Errorf("saved baseline contains %q", secret)
		}
	}
	// The pin file's plain SHA-256 must not be there (it could be guessed).
	st, _ := loadSaved(store)
	plain := sha256.Sum256([]byte("4821\n"))
	if bytes.Equal(st.Files[root+"/pin"].Hash, plain[:]) {
		t.Error("saved hash is an unkeyed SHA-256")
	}
}

// Only paths watched by both runs are compared.
func TestOfflineChangesOnlyCommonRoots(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	write(t, a+"/x", "1\n")
	write(t, b+"/y", "1\n")
	store := memStore{}
	restart(t, store, []string{a})
	// Second run also watches b: its files are not "created offline".
	if _, changes := restart(t, store, []string{a, b}); len(changes) != 0 {
		t.Errorf("a newly watched directory was reported: %+v", changes)
	}
	// A directory no longer watched: its files are not "deleted offline".
	if _, changes := restart(t, store, []string{b}); len(changes) != 0 {
		t.Errorf("an unwatched directory was reported: %+v", changes)
	}
}

func TestStateKeyAndVersion(t *testing.T) {
	store := memStore{}
	k1, err := loadOrCreateKey(store)
	if err != nil || len(k1) != RedactionKeySize {
		t.Fatalf("key %d bytes, %v", len(k1), err)
	}
	k2, _ := loadOrCreateKey(store)
	if !bytes.Equal(k1, k2) {
		t.Error("key changed between loads")
	}
	store[stateKeyFile] = []byte("short")
	if _, err := loadOrCreateKey(store); err == nil {
		t.Error("a short key was accepted")
	}
	store[stateBaselineFile] = []byte(`{"version":99}`)
	if _, err := loadSaved(store); err == nil {
		t.Error("an unknown version was accepted")
	}
	store[stateBaselineFile] = []byte(`{not json`)
	if _, err := loadSaved(store); err == nil {
		t.Error("damaged state was accepted")
	}
}
