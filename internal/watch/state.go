package watch

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/Talfaza/hyperion/internal/platform"
)

// With --state-dir, the baseline survives restarts: it is saved while watch
// runs and compared with the files when it starts again, so a change made
// while watch was stopped (a reboot, an upgrade, someone stopping it on
// purpose) is still reported. Nothing secret is saved: content is stored
// with secrets masked and hashes are keyed (see Redactor), with the key in
// the same root-only directory.
const (
	stateBaselineFile = "baseline.json"
	stateKeyFile      = "redaction.key"
	stateVersion      = 1
	// maxStateSize bounds the saved baseline: Limits.MaxTotal of content
	// plus JSON and base64 overhead.
	maxStateSize = 64 << 20
	// SaveEvery is how often a changed baseline is saved while watch runs.
	SaveEvery = time.Minute
)

// stateStore is where state is kept: *platform.StateDir, or a fake in tests.
type stateStore interface {
	ReadFile(name string, max int64) ([]byte, error)
	WriteFile(name string, data []byte) error
}

var _ stateStore = (*platform.StateDir)(nil)

type savedState struct {
	Version  int                   `json:"version"`
	Saved    time.Time             `json:"saved"`
	Roots    []string              `json:"roots"`
	Complete bool                  `json:"complete"`
	Files    map[string]savedEntry `json:"files"`
}

type savedEntry struct {
	Kind    Kind   `json:"kind"`
	Size    int64  `json:"size"`
	Hash    []byte `json:"hash,omitempty"`
	Content []byte `json:"content,omitempty"`
	Mode    uint32 `json:"mode"`
	UID     uint32 `json:"uid"`
	GID     uint32 `json:"gid"`
}

// loadOrCreateKey returns the redaction key kept in dir, creating it on
// first use.
func loadOrCreateKey(dir stateStore) ([]byte, error) {
	key, err := dir.ReadFile(stateKeyFile, RedactionKeySize)
	if err == nil {
		if len(key) != RedactionKeySize {
			return nil, fmt.Errorf("%s: %d bytes, want %d", stateKeyFile, len(key), RedactionKeySize)
		}
		return key, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	key = make([]byte, RedactionKeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := dir.WriteFile(stateKeyFile, key); err != nil {
		return nil, err
	}
	return key, nil
}

// Save writes the baseline to dir.
func (b *Baseline) Save(dir stateStore, roots []string, now time.Time) error {
	b.mu.Lock()
	st := savedState{Version: stateVersion, Saved: now, Roots: roots, Complete: b.complete,
		Files: make(map[string]savedEntry, len(b.files))}
	for p, e := range b.files {
		se := savedEntry{Kind: e.Kind, Size: e.Size, Content: e.Content, Mode: e.Mode, UID: e.UID, GID: e.GID}
		if e.Hash != ([32]byte{}) {
			se.Hash = e.Hash[:]
		}
		st.Files[p] = se
	}
	b.mu.Unlock()
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return dir.WriteFile(stateBaselineFile, data)
}

// loadSaved reads the saved baseline; nil when there is none yet.
func loadSaved(dir stateStore) (*savedState, error) {
	data, err := dir.ReadFile(stateBaselineFile, maxStateSize)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st savedState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("%s: %w", stateBaselineFile, err)
	}
	if st.Version != stateVersion {
		return nil, fmt.Errorf("%s: version %d, want %d", stateBaselineFile, st.Version, stateVersion)
	}
	return &st, nil
}

func (se savedEntry) entry() Entry {
	e := Entry{Kind: se.Kind, Size: se.Size, Content: se.Content, Mode: se.Mode, UID: se.UID, GID: se.GID}
	copy(e.Hash[:], se.Hash)
	if e.Kind == KindText && e.Content == nil {
		e.Content = []byte{}
	}
	return e
}

// OfflineChanges compares a saved baseline with the current one and returns
// what changed while watch was not running, oldest path first. Only paths
// under directories watched by both runs are compared, and a file missing
// from an incomplete snapshot is never taken for created or deleted.
func (b *Baseline) OfflineChanges(saved *savedState, roots []string, now time.Time) []Event {
	if saved == nil {
		return nil
	}
	inBoth := func(p string) bool { return under(p, roots) && under(p, saved.Roots) }
	b.mu.Lock()
	cur := make(map[string]Entry, len(b.files))
	for p, e := range b.files {
		if inBoth(p) {
			cur[p] = e
		}
	}
	complete := b.complete
	b.mu.Unlock()

	paths := map[string]bool{}
	for p := range cur {
		paths[p] = true
	}
	for p := range saved.Files {
		if inBoth(p) {
			paths[p] = true
		}
	}
	sorted := make([]string, 0, len(paths))
	for p := range paths {
		sorted = append(sorted, p)
	}
	sort.Strings(sorted)

	empty := Entry{Kind: KindText, Hash: b.red.Sum(nil), Content: []byte{}}
	var out []Event
	for _, p := range sorted {
		se, wasThere := saved.Files[p]
		e := Event{Time: now, Path: p, Offline: true, NotBefore: saved.Saved}
		c, isThere := cur[p]
		old := se.entry()
		switch {
		case wasThere && isThere:
			contentChanged := old.Kind != c.Kind || old.Hash != c.Hash || (c.Kind == KindTooLarge && old.Size != c.Size)
			if contentChanged {
				e.Op = OpWrite
				e.Diff, e.DiffNote = compare(old, c)
			}
			if old.Mode != c.Mode {
				m := c.Mode
				e.Mode = &m
				if !contentChanged {
					e.Op = OpChmod
				}
			}
			if old.UID != c.UID || old.GID != c.GID {
				u, g := c.UID, c.GID
				e.NewOwner, e.NewGroup = &u, &g
				if e.Op == "" {
					e.Op = OpChown
				}
			}
			if e.Op == "" {
				continue
			}
		case wasThere:
			if !complete {
				continue // may only be missing from this snapshot
			}
			e.Op = OpDelete
			if old.Kind == KindText {
				e.Diff = unifiedDiff(old.Content, nil)
			}
		default:
			e.Op = OpCreate
			if !saved.Complete {
				e.DiffNote = NoteNoBaseline
				break
			}
			e.Diff, e.DiffNote = compare(empty, c)
		}
		out = append(out, e)
	}
	return out
}

// under reports whether path is inside one of the directories.
func under(path string, dirs []string) bool {
	for _, d := range dirs {
		if path == d || strings.HasPrefix(path, strings.TrimSuffix(d, "/")+"/") {
			return true
		}
	}
	return false
}
