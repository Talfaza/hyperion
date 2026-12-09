package watch

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func write(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshot(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/hosts", "127.0.0.1 localhost\n")
	write(t, root+"/ssh/sshd_config", "PasswordAuthentication no\n")
	write(t, root+"/ssh/ssh_host_ed25519_key", "-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n")
	write(t, root+"/ssh/ssh_host_ed25519_key.pub", "ssh-ed25519 AAAA host\n")
	write(t, root+"/shadow", "root:$6$hash:19000::::::\n")
	write(t, root+"/ld.so.cache", "glibc\x00binary")
	write(t, root+"/big", strings.Repeat("x", 300))
	write(t, root+"/pki/ca.pem", "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
	write(t, root+"/pki/server.pem", "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n-----BEGIN EC PRIVATE KEY-----\nsecret\n")
	write(t, root+"/app/settings", "-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n")
	if err := os.Symlink(root+"/hosts", root+"/link"); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(root+"/fifo", 0o600); err != nil {
		t.Fatal(err)
	}

	lim := DefaultLimits
	lim.MaxFileSize = 256
	var warnings []string
	b := Snapshot([]string{root}, lim, testRedactor(t), func(s string) { warnings = append(warnings, s) })
	if len(warnings) != 0 {
		t.Errorf("unexpected warnings: %q", warnings)
	}

	want := map[string]Kind{
		"hosts":                        KindText,
		"ssh/sshd_config":              KindText,
		"ssh/ssh_host_ed25519_key":     KindSensitive,
		"ssh/ssh_host_ed25519_key.pub": KindText,
		"shadow":                       KindSensitive,
		"ld.so.cache":                  KindBinary,
		"big":                          KindTooLarge,
		"pki/ca.pem":                   KindText,
		"pki/server.pem":               KindSensitive,
		"app/settings":                 KindSensitive,
	}
	for rel, kind := range want {
		e, ok := b.Lookup(root + "/" + rel)
		if !ok {
			t.Errorf("%s: not in baseline", rel)
			continue
		}
		if e.Kind != kind {
			t.Errorf("%s: kind %d, want %d", rel, e.Kind, kind)
		}
		if (e.Content != nil) != (kind == KindText) {
			t.Errorf("%s: content kept = %v, want %v", rel, e.Content != nil, kind == KindText)
		}
	}
	for _, rel := range []string{"link", "fifo"} {
		if _, ok := b.Lookup(root + "/" + rel); ok {
			t.Errorf("%s: should not be in the baseline", rel)
		}
	}
	if e, _ := b.Lookup(root + "/hosts"); string(e.Content) != "127.0.0.1 localhost\n" {
		t.Errorf("hosts content = %q", e.Content)
	}
}

// Secret files are hashed so a change is still detected, but their bytes
// are never kept.
func TestSnapshotSensitiveKeepsNoBytes(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/shadow", "root:$6$supersecret:19000::::::\n")
	b := Snapshot([]string{root}, DefaultLimits, testRedactor(t), nil)
	e, _ := b.Lookup(root + "/shadow")
	if e.Content != nil || e.Hash == ([32]byte{}) || e.Size == 0 {
		t.Fatalf("shadow entry = %+v, want hash and size only", e)
	}
	write(t, root+"/shadow", "root:$6$changed:19000::::::\n")
	prev, _, err := b.Refresh(root + "/shadow")
	if err != nil {
		t.Fatal(err)
	}
	now, _ := b.Lookup(root + "/shadow")
	if prev.Hash == now.Hash {
		t.Error("hash did not change after the file changed")
	}
}

func TestRefreshAndForget(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/a.conf", "one\n")
	b := Snapshot([]string{root}, DefaultLimits, testRedactor(t), nil)

	write(t, root+"/a.conf", "two\n")
	prev, _, err := b.Refresh(root + "/a.conf")
	if err != nil || string(prev.Content) != "one\n" {
		t.Fatalf("Refresh = %q, %v; want previous content \"one\\n\"", prev.Content, err)
	}
	if e, _ := b.Lookup(root + "/a.conf"); string(e.Content) != "two\n" {
		t.Errorf("after Refresh content = %q", e.Content)
	}

	// A new file appears.
	write(t, root+"/b.conf", "new\n")
	if prev, known, err := b.Refresh(root + "/b.conf"); err != nil || known || prev.Content != nil {
		t.Errorf("Refresh(new) = %+v, known %v, %v; want no previous entry", prev, known, err)
	}

	// A file that is gone is forgotten.
	if err := os.Remove(root + "/a.conf"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Refresh(root + "/a.conf"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Refresh(removed) err = %v, want ErrNotExist", err)
	}
	if _, ok := b.Lookup(root + "/a.conf"); ok {
		t.Error("removed file still in baseline")
	}

	// A file replaced by a symlink is not followed.
	if err := os.Remove(root + "/b.conf"); err != nil {
		t.Fatal(err)
	}
	write(t, root+"/target", "outside\n")
	if err := os.Symlink(root+"/target", root+"/b.conf"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Refresh(root + "/b.conf"); err == nil {
		t.Error("Refresh followed a symlink")
	}
	if _, ok := b.Lookup(root + "/b.conf"); ok {
		t.Error("symlinked path still in baseline")
	}

	b.Forget(root + "/target")
	if _, ok := b.Lookup(root + "/target"); ok {
		t.Error("Forget kept the entry")
	}
	if b.total != 0 {
		t.Errorf("content bytes accounted = %d, want 0", b.total)
	}
}

func TestLimits(t *testing.T) {
	root := t.TempDir()
	for _, n := range []string{"a", "b", "c", "d"} {
		write(t, root+"/"+n, strings.Repeat(n, 10))
	}

	t.Run("total", func(t *testing.T) {
		lim := DefaultLimits
		lim.MaxTotal = 25 // two files fit
		b := Snapshot([]string{root}, lim, testRedactor(t), nil)
		text, over := 0, 0
		for _, n := range []string{"a", "b", "c", "d"} {
			e, _ := b.Lookup(root + "/" + n)
			switch e.Kind {
			case KindText:
				text++
			case KindOverBudget:
				over++
				if e.Hash == ([32]byte{}) {
					t.Errorf("%s: over-budget entry has no hash", n)
				}
			}
		}
		if text != 2 || over != 2 || b.total != 20 {
			t.Errorf("text=%d over=%d total=%d, want 2, 2, 20", text, over, b.total)
		}
	})

	t.Run("files", func(t *testing.T) {
		lim := DefaultLimits
		lim.MaxFiles = 3
		var warnings []string
		b := Snapshot([]string{root}, lim, testRedactor(t), func(s string) { warnings = append(warnings, s) })
		if len(b.files) != 3 || len(warnings) != 1 {
			t.Errorf("tracked %d files with warnings %q, want 3 and one warning", len(b.files), warnings)
		}
		write(t, root+"/e", "late\n")
		if _, _, err := b.Refresh(root + "/e"); !errors.Is(err, ErrBaselineFull) {
			t.Errorf("Refresh(new) past the limit: err = %v, want ErrBaselineFull", err)
		}
	})

	t.Run("depth", func(t *testing.T) {
		deep := t.TempDir()
		write(t, deep+"/1/2/f", "ok\n")
		write(t, deep+"/1/2/3/g", "too deep\n")
		lim := DefaultLimits
		lim.MaxDepth = 3
		b := Snapshot([]string{deep}, lim, testRedactor(t), nil)
		if _, ok := b.Lookup(deep + "/1/2/f"); !ok {
			t.Error("depth-3 file missing")
		}
		if _, ok := b.Lookup(deep + "/1/2/3/g"); ok {
			t.Error("depth-4 file tracked past MaxDepth")
		}
	})
}

func TestSensitive(t *testing.T) {
	yes := []string{
		"/etc/shadow", "/etc/gshadow-", "/etc/security/opasswd",
		"/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_ed25519_key",
		"/root/.ssh/id_ed25519", "/root/.ssh/id_rsa",
		"/etc/ssl/private/server.crt", "/etc/pki/tls/private/x",
		"/etc/nginx/tls.key", "/etc/krb5.keytab", "/etc/pki/tls/private/key.pem",
	}
	no := []string{
		"/etc/passwd", "/etc/ssh/sshd_config", "/etc/ssh/ssh_host_rsa_key.pub",
		"/root/.ssh/id_ed25519.pub", "/root/.ssh/authorized_keys", "/etc/hosts",
		"/etc/id_mapping", "/etc/privateer.conf", "/etc/pki/tls/cert.pem",
	}
	for _, p := range yes {
		if !Sensitive(p) {
			t.Errorf("Sensitive(%q) = false", p)
		}
	}
	for _, p := range no {
		if Sensitive(p) {
			t.Errorf("Sensitive(%q) = true", p)
		}
	}
}

func TestIsBinary(t *testing.T) {
	if isBinary([]byte("plain\ntext\n")) {
		t.Error("text reported binary")
	}
	if !isBinary([]byte("ELF\x00")) {
		t.Error("NUL byte not reported binary")
	}
	// Only the first 8 KiB are inspected, like git.
	late := append(bytes.Repeat([]byte("a"), 9<<10), 0)
	if isBinary(late) {
		t.Error("NUL past 8 KiB reported binary")
	}
}

func describeAfter(t *testing.T, b *Baseline, e Event) Event {
	t.Helper()
	b.Describe(&e)
	return e
}

func TestDescribe(t *testing.T) {
	root := t.TempDir()
	cfg := root + "/sshd_config"
	write(t, cfg, "Port 22\nPasswordAuthentication no\n")
	write(t, root+"/shadow", "root:$6$a:1::::::\n")
	write(t, root+"/blob", "a\x00b")
	write(t, root+"/old.conf", "kept\n")
	b := Snapshot([]string{root}, DefaultLimits, testRedactor(t), nil)

	// An atomic save (sed -i): the target's old content against the new.
	write(t, cfg, "Port 22\nPasswordAuthentication yes\n")
	e := describeAfter(t, b, Event{Op: OpWrite, Path: cfg, Ops: []Op{OpCreate, OpWrite, OpRename}})
	want := "@@ -1,2 +1,2 @@\n Port 22\n-PasswordAuthentication no\n+PasswordAuthentication yes\n"
	if e.Diff != want || e.DiffNote != "" {
		t.Errorf("write: diff %q note %q, want %q", e.Diff, e.DiffNote, want)
	}
	// The baseline moved on: the next change diffs against "yes".
	write(t, cfg, "Port 2222\nPasswordAuthentication yes\n")
	if e := describeAfter(t, b, Event{Op: OpWrite, Path: cfg}); !strings.Contains(e.Diff, "-Port 22\n+Port 2222\n") {
		t.Errorf("second write: %q", e.Diff)
	}
	if e := describeAfter(t, b, Event{Op: OpWrite, Path: cfg}); e.Diff != "" || e.DiffNote != NoteUnchanged {
		t.Errorf("touch: diff %q note %q, want unchanged", e.Diff, e.DiffNote)
	}

	write(t, root+"/shadow", "root:$6$b:1::::::\n")
	if e := describeAfter(t, b, Event{Op: OpWrite, Path: root + "/shadow"}); e.Diff != "" || e.DiffNote != NoteSensitive {
		t.Errorf("shadow: diff %q note %q", e.Diff, e.DiffNote)
	}
	write(t, root+"/blob", "a\x00c")
	if e := describeAfter(t, b, Event{Op: OpWrite, Path: root + "/blob"}); e.DiffNote != NoteBinary {
		t.Errorf("binary: note %q", e.DiffNote)
	}

	// New file: the kernel saw it created, so it diffs against nothing.
	write(t, root+"/new.conf", "a\nb\n")
	if e := describeAfter(t, b, Event{Op: OpCreate, Path: root + "/new.conf"}); e.Diff != "@@ -0,0 +1,2 @@\n+a\n+b\n" {
		t.Errorf("create: %q", e.Diff)
	}
	// mv within the tree: the baseline follows, the content is unchanged.
	if err := os.Rename(root+"/old.conf", root+"/moved.conf"); err != nil {
		t.Fatal(err)
	}
	if e := describeAfter(t, b, Event{Op: OpRename, Path: root + "/moved.conf", From: root + "/old.conf"}); e.DiffNote != NoteUnchanged {
		t.Errorf("rename: diff %q note %q", e.Diff, e.DiffNote)
	}
	if _, ok := b.Lookup(root + "/old.conf"); ok {
		t.Error("rename source still in baseline")
	}
	// Delete shows the last known content removed.
	if err := os.Remove(root + "/moved.conf"); err != nil {
		t.Fatal(err)
	}
	if e := describeAfter(t, b, Event{Op: OpDelete, Path: root + "/moved.conf"}); e.Diff != "@@ -1 +0,0 @@\n-kept\n" {
		t.Errorf("delete: %q", e.Diff)
	}
	// Written then gone before the change was reported.
	if e := describeAfter(t, b, Event{Op: OpWrite, Path: root + "/vanished"}); e.DiffNote != NoteGone {
		t.Errorf("gone: note %q", e.DiffNote)
	}
	// Attribute changes don't touch content.
	if e := describeAfter(t, b, Event{Op: OpChmod, Path: cfg}); e.Diff != "" || e.DiffNote != "" {
		t.Errorf("chmod: diff %q note %q", e.Diff, e.DiffNote)
	}
}

// A file that existed before watch started but isn't in the baseline is
// never shown as entirely new.
func TestDescribeNoBaseline(t *testing.T) {
	root := t.TempDir()
	b := Snapshot([]string{root}, DefaultLimits, testRedactor(t), nil)
	write(t, root+"/late", "x\n")
	if e := describeAfter(t, b, Event{Op: OpWrite, Path: root + "/late"}); e.Diff != "" || e.DiffNote != NoteNoBaseline {
		t.Errorf("write without baseline: diff %q note %q", e.Diff, e.DiffNote)
	}
	// An incomplete snapshot can't vouch that a renamed-in file is new.
	b.complete = false
	write(t, root+"/in", "y\n")
	if e := describeAfter(t, b, Event{Op: OpRename, Path: root + "/in"}); e.DiffNote != NoteNoBaseline {
		t.Errorf("rename into incomplete baseline: diff %q note %q", e.Diff, e.DiffNote)
	}
}

func TestDescribeContended(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/f", "a\n")
	b := Snapshot([]string{root}, DefaultLimits, testRedactor(t), nil)
	write(t, root+"/f", "b\n")
	e := Event{Op: OpWrite, Path: root + "/f", contended: true}
	if b.Describe(&e); e.Diff == "" || e.DiffNote != NoteContended {
		t.Errorf("first: diff %q note %q, want a diff with the contended note", e.Diff, e.DiffNote)
	}
	// The other process's change was already in that diff.
	e = Event{Op: OpWrite, Path: root + "/f", contended: true}
	if b.Describe(&e); e.DiffNote != NoteContended {
		t.Errorf("second: note %q, want the contended note instead of unchanged", e.DiffNote)
	}
}
