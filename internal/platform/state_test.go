package platform

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// trustTempAncestors lets tests use t.TempDir(), which lives under /tmp.
func trustTempAncestors(t *testing.T) {
	t.Helper()
	saved := checkAncestors
	checkAncestors = func(string) error { return nil }
	t.Cleanup(func() { checkAncestors = saved })
}

func TestStateDirCreatesPrivateDirectory(t *testing.T) {
	trustTempAncestors(t)
	path := filepath.Join(t.TempDir(), "var/lib/hyperion/watch")
	d, err := OpenStateDir(path)
	if err != nil {
		t.Fatal(err)
	}
	for p := path; p != filepath.Dir(filepath.Dir(filepath.Dir(path))); p = filepath.Dir(p) {
		info, err := os.Stat(p)
		if err != nil || info.Mode().Perm() != 0o700 {
			t.Errorf("%s: mode %v, %v; want 0700", p, info.Mode().Perm(), err)
		}
	}
	if d.Path() != path {
		t.Errorf("Path() = %q", d.Path())
	}
}

func TestStateDirWriteRead(t *testing.T) {
	trustTempAncestors(t)
	d, err := OpenStateDir(filepath.Join(t.TempDir(), "s"))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.WriteFile("baseline.json", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := d.WriteFile("baseline.json", []byte("two")); err != nil {
		t.Fatal(err)
	}
	got, err := d.ReadFile("baseline.json", 100)
	if err != nil || string(got) != "two" {
		t.Fatalf("ReadFile = %q, %v", got, err)
	}
	info, _ := os.Stat(filepath.Join(d.Path(), "baseline.json"))
	if info.Mode().Perm() != 0o600 {
		t.Errorf("file mode %v, want 0600", info.Mode().Perm())
	}
	entries, _ := os.ReadDir(d.Path())
	if len(entries) != 1 {
		t.Errorf("leftover temp files: %v", entries)
	}
	if _, err := d.ReadFile("baseline.json", 2); !errors.Is(err, ErrOverLimit) {
		t.Errorf("over the limit: %v", err)
	}
	if _, err := d.ReadFile("missing", 100); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
}

func TestStateDirRejects(t *testing.T) {
	trustTempAncestors(t)
	root := t.TempDir()

	open := filepath.Join(root, "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStateDir(open); !errors.Is(err, ErrUntrustedStateDir) {
		t.Errorf("group/other-readable dir: %v", err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStateDir(link); !errors.Is(err, ErrUntrustedStateDir) {
		t.Errorf("symlinked dir: %v", err)
	}
	if _, err := OpenStateDir("relative/dir"); err == nil {
		t.Error("relative path accepted")
	}

	d, err := OpenStateDir(filepath.Join(root, "ok"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", "../x", "a/b", ".hidden", "/etc/passwd"} {
		if err := d.WriteFile(name, []byte("x")); err == nil {
			t.Errorf("WriteFile(%q) accepted", name)
		}
	}
	// A state file others can read is not trusted.
	p := filepath.Join(d.Path(), "loose")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReadFile("loose", 100); !errors.Is(err, ErrUntrustedStateDir) {
		t.Errorf("0644 state file: %v", err)
	}
	// Writing never follows a symlink planted at the name.
	if err := os.Symlink("/etc/hostname", filepath.Join(d.Path(), "planted")); err != nil {
		t.Fatal(err)
	}
	if err := d.WriteFile("planted", []byte("x")); err != nil {
		t.Fatal(err) // rename replaces the link itself
	}
	if target, err := os.Readlink(filepath.Join(d.Path(), "planted")); err == nil {
		t.Errorf("planted symlink still points to %s", target)
	}
}

// The real ancestor check refuses a directory under world-writable /tmp.
func TestStateDirRejectsWorldWritableParent(t *testing.T) {
	_, err := OpenStateDir(filepath.Join(t.TempDir(), "state"))
	if !errors.Is(err, ErrUntrustedStateDir) || !strings.Contains(err.Error(), "writable only by root") {
		t.Errorf("state dir under /tmp: %v", err)
	}
}
