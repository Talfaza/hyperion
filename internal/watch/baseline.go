package watch

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/Talfaza/hyperion/internal/platform"
	"golang.org/x/sys/unix"
)

// Limits bound what the baseline keeps in memory.
type Limits struct {
	MaxFileSize int64 // files larger than this are tracked by size only
	MaxTotal    int64 // bytes of content kept across all files
	MaxFiles    int   // files tracked at all
	MaxDepth    int   // directory levels below a watched root
}

// DefaultLimits keep the snapshot of a typical /etc (2-3k files, a few MiB
// of text) whole, and bound it on hosts that put large data under /etc.
var DefaultLimits = Limits{
	MaxFileSize: 256 << 10,
	MaxTotal:    32 << 20,
	MaxFiles:    20000,
	// The kernel records at most 10 name components per path (struct side),
	// so deeper files can't be matched to their event anyway.
	MaxDepth: 10,
}

// Kind says how much of a file the baseline holds.
type Kind uint8

const (
	KindText       Kind = iota // Content holds the whole file
	KindBinary                 // contains a NUL byte: Hash only
	KindSensitive              // secret material (shadow, private keys): Hash only, never the bytes
	KindTooLarge               // over Limits.MaxFileSize: Size only
	KindOverBudget             // Limits.MaxTotal was reached: Hash only
)

// Entry is what the baseline knows about one file.
type Entry struct {
	Kind    Kind
	Size    int64
	Hash    [sha256.Size]byte // keyed (Redactor.Sum); zero for KindTooLarge
	Content []byte            // set for KindText only, secrets masked
	// Mode, UID and GID are the file's permission bits and owner, so a
	// chmod or chown made while watch was stopped is caught too.
	Mode     uint32
	UID, GID uint32
}

// Baseline holds the last known content of the files under the watched
// roots, so a change can later be shown as a diff. It is safe for
// concurrent use.
type Baseline struct {
	lim Limits
	// red hashes content (keyed) and masks secrets before anything is kept:
	// the baseline never holds a password, in memory or on disk.
	red *Redactor

	mu    sync.Mutex
	files map[string]Entry
	total int64 // bytes held in Content
	// complete is false once the snapshot skipped anything (unreadable
	// file, limit reached): a path missing from it may then have existed.
	complete bool
}

// Snapshot reads every regular file under roots. Symlinks are not followed,
// other filesystems mounted below a root are skipped, and unreadable files
// are skipped with a warning. Snapshot never fails: an incomplete baseline
// only means fewer diffs.
func Snapshot(roots []string, lim Limits, red *Redactor, warn func(string)) *Baseline {
	b := &Baseline{lim: lim, red: red, files: map[string]Entry{}, complete: true}
	report := warn
	warn = func(msg string) {
		b.complete = false
		if report != nil {
			report(msg)
		}
	}
	for _, root := range roots {
		var rootSt unix.Stat_t
		if err := unix.Lstat(root, &rootSt); err != nil {
			warn(fmt.Sprintf("baseline: %s: %v", root, err))
			continue
		}
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				warn(fmt.Sprintf("baseline: %v", err))
				if d != nil && d.IsDir() && path != root {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if path == root {
					return nil
				}
				if depth(root, path) >= lim.MaxDepth {
					return fs.SkipDir
				}
				var st unix.Stat_t
				if unix.Lstat(path, &st) != nil || st.Dev != rootSt.Dev {
					return fs.SkipDir // another filesystem (e.g. /boot/efi)
				}
				return nil
			}
			if !d.Type().IsRegular() || depth(root, path) > lim.MaxDepth {
				return nil
			}
			switch _, _, err := b.Refresh(path); {
			case errors.Is(err, ErrBaselineFull):
				warn(fmt.Sprintf("baseline: more than %d files, the rest are not diffed", lim.MaxFiles))
				return fs.SkipAll
			case err != nil && !errors.Is(err, fs.ErrNotExist):
				warn(fmt.Sprintf("baseline: %v", err))
			}
			return nil
		})
	}
	return b
}

// Lookup returns the entry for path.
func (b *Baseline) Lookup(path string) (Entry, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.files[path]
	return e, ok
}

// ErrBaselineFull is returned by Refresh for a new file once Limits.MaxFiles
// files are tracked.
var ErrBaselineFull = errors.New("baseline file limit reached")

// Refresh re-reads path and replaces its entry, returning the previous one
// (known is false when there was none). A file that is gone, or is no
// longer a regular file, is forgotten and its error returned.
func (b *Baseline) Refresh(path string) (prev Entry, known bool, err error) {
	e, err := b.read(path)
	b.mu.Lock()
	defer b.mu.Unlock()
	prev, known = b.files[path]
	if err == nil && !known && len(b.files) >= b.lim.MaxFiles {
		return prev, false, ErrBaselineFull
	}
	b.total -= int64(len(prev.Content))
	if err != nil {
		delete(b.files, path)
		return prev, known, err
	}
	if e.Kind == KindText && b.total+int64(len(e.Content)) > b.lim.MaxTotal {
		e.Kind, e.Content = KindOverBudget, nil
	}
	b.total += int64(len(e.Content))
	b.files[path] = e
	return prev, known, nil
}

// Forget drops path (after a delete or a rename away).
func (b *Baseline) Forget(path string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.total -= int64(len(b.files[path].Content))
	delete(b.files, path)
}

// read loads one file through platform.ReadFileNoFollow: no symlink is
// followed, a FIFO never blocks, and at most MaxFileSize bytes are read.
func (b *Baseline) read(path string) (Entry, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return Entry{}, err
	}
	attrs := Entry{Mode: st.Mode & 0o7777, UID: st.Uid, GID: st.Gid}
	data, size, err := platform.ReadFileNoFollow(path, b.lim.MaxFileSize)
	if errors.Is(err, platform.ErrOverLimit) {
		attrs.Kind, attrs.Size = KindTooLarge, size
		return attrs, nil
	}
	if err != nil {
		return Entry{}, err
	}
	e := attrs
	e.Kind, e.Size, e.Hash = KindText, int64(len(data)), b.red.Sum(data)
	switch {
	case Sensitive(path) || hasPrivateKey(data):
		e.Kind = KindSensitive
	case isBinary(data):
		e.Kind = KindBinary
	default:
		e.Content = b.red.Text(path, data)
	}
	return e, nil
}

// Sensitive reports whether path, by its name alone, holds secret material
// whose content must never be kept or shown, only whether it changed.
// Files of any other name are also treated as sensitive when they contain a
// PEM private key (see hasPrivateKey), which is how .pem files are judged:
// most are public certificates.
func Sensitive(path string) bool {
	base := filepath.Base(path)
	switch base {
	case "shadow", "shadow-", "gshadow", "gshadow-", "master.passwd", "security-opasswd", "opasswd":
		return true
	}
	if strings.HasSuffix(base, ".key") || strings.HasSuffix(base, ".p12") || strings.HasSuffix(base, ".pfx") ||
		strings.HasSuffix(base, ".keytab") {
		return true
	}
	if strings.HasSuffix(base, ".pub") {
		return false
	}
	// ssh_host_ed25519_key, id_rsa, id_ed25519_sk, …
	if strings.HasPrefix(base, "ssh_host_") && strings.HasSuffix(base, "_key") {
		return true
	}
	if strings.HasPrefix(base, "id_") && filepath.Base(filepath.Dir(path)) == ".ssh" {
		return true
	}
	// Private key directories: /etc/ssl/private, /etc/pki/tls/private, …
	return slices.Contains(strings.Split(filepath.Dir(path), "/"), "private")
}

// hasPrivateKey matches PEM private key blocks of every kind ("BEGIN
// PRIVATE KEY", "BEGIN RSA PRIVATE KEY", "BEGIN ENCRYPTED PRIVATE KEY",
// "BEGIN OPENSSH PRIVATE KEY", …).
func hasPrivateKey(data []byte) bool {
	return bytes.Contains(data, []byte("PRIVATE KEY-----"))
}

// isBinary uses the same rule as git and diff: a NUL byte in the first 8 KiB.
func isBinary(data []byte) bool {
	if len(data) > 8<<10 {
		data = data[:8<<10]
	}
	return bytes.IndexByte(data, 0) >= 0
}

// depth counts the directory levels of path below root ("/etc/a/b" under
// "/etc" is 2).
func depth(root, path string) int {
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." {
		return 0
	}
	return strings.Count(rel, "/") + 1
}

// Notes explain a change that has no text diff.
const (
	NoteUnchanged  = "content unchanged"
	NoteSensitive  = "content changed (sensitive file, not shown)"
	NoteBinary     = "binary file changed"
	NoteTooLarge   = "file too large to diff"
	NoteOverBudget = "content changed (not diffed: baseline memory limit reached)"
	NoteNoBaseline = "no baseline (changed before watch started, or over the limits)"
	NoteGone       = "file no longer exists"
	NoteUnreadable = "file could not be read"
	NoteContended  = "another process changed the file at the same time: this diff may include its change"
)

// Describe sets e.Diff, or e.DiffNote when there is no text diff, for a
// merged change, and brings the baseline up to date with it.
func (b *Baseline) Describe(e *Event) {
	switch e.Op {
	case OpChmod, OpChown:
		return // attributes only: the content did not change
	case OpDelete:
		prev, known := b.Lookup(e.Path)
		b.Forget(e.Path)
		switch {
		case !known:
			e.DiffNote = NoteNoBaseline
		case prev.Kind == KindText:
			e.Diff = unifiedDiff(prev.Content, nil)
		}
		return
	}

	// A rename within the watched tree carries the source's baseline.
	var from Entry
	fromKnown := false
	if e.Op == OpRename && e.From != "" {
		from, fromKnown = b.Lookup(e.From)
		b.Forget(e.From)
	}
	prev, known, err := b.Refresh(e.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		e.DiffNote = NoteGone
		return
	case errors.Is(err, ErrBaselineFull):
		e.DiffNote = NoteNoBaseline
		return
	case err != nil:
		e.DiffNote = NoteUnreadable
		return
	}
	cur, _ := b.Lookup(e.Path)
	if !known && fromKnown {
		prev, known = from, true
	}
	if !known {
		// The kernel saw the file created, or it arrived by rename or an
		// atomic save into a fully snapshotted tree: it is new, diff it
		// against nothing.
		b.mu.Lock()
		complete := b.complete
		b.mu.Unlock()
		// link(2) fails when the name exists, so a link is always new.
		if e.Op != OpCreate && e.Op != OpLink && !(complete && (e.Op == OpRename || slices.Contains(e.Ops, OpCreate))) {
			e.DiffNote = NoteNoBaseline
			return
		}
		prev = Entry{Kind: KindText, Hash: b.red.Sum(nil), Content: []byte{}}
	}
	e.Diff, e.DiffNote = compare(prev, cur)
	if e.contended && (e.Diff != "" || e.DiffNote == NoteUnchanged) {
		e.DiffNote = NoteContended
	}
}

// compare explains old → cur: a text diff when both are text, otherwise a
// note.
func compare(old, cur Entry) (diff, note string) {
	same := old.Kind == cur.Kind && old.Hash == cur.Hash && old.Kind != KindTooLarge
	switch {
	case same:
		return "", NoteUnchanged
	case old.Kind == KindSensitive || cur.Kind == KindSensitive:
		return "", NoteSensitive
	case old.Kind == KindBinary || cur.Kind == KindBinary:
		return "", NoteBinary
	case old.Kind == KindTooLarge || cur.Kind == KindTooLarge:
		return "", NoteTooLarge
	case old.Kind == KindOverBudget || cur.Kind == KindOverBudget:
		return "", NoteOverBudget
	}
	return unifiedDiff(old.Content, cur.Content), ""
}
