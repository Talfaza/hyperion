package watch

import (
	"sort"
	"time"
)

// Merging folds the events of one change into a single Event: `sed -i`
// creates a temp file, writes it and renames it over the target (three
// events), a script appends to a file in a loop (many). Events merge only
// when the same process (pid, euid and login uid) touches the same path, so
// attribution stays exact.
const (
	// MergeHold caps how long a busy path is held back: a file written
	// continuously is still reported every MergeHold.
	MergeHold = 2 * time.Second
	// MergeLimit caps the paths held at once; past it the oldest is
	// reported early, so a flood of events cannot grow memory.
	MergeLimit = 4096
	// maxOps caps the operations listed for one change; consecutive
	// repeats are listed once (a write loop is "write", not 500 of them).
	maxOps = 32
)

// Merger groups events per path until the path has been quiet for the
// merge window. It is not safe for concurrent use; times are passed in so
// it can be driven by a test clock.
type Merger struct {
	quiet, hold time.Duration
	limit       int
	groups      map[string]*group
}

type group struct {
	ev          Event // the first event's time and attribution, updated fields
	ops         []Op  // listed operations, see add
	seen        map[Op]bool
	lastOp      Op
	first, last time.Time
	// replaced is set when a file created in the window was renamed onto
	// this path: an atomic save (sed -i, vim, install), reported as a write.
	replaced bool
	// contended is set when another process touched the path while this
	// change was pending (see Event.contended).
	contended bool
}

// NewMerger reports a path once it has been quiet for quiet, or after hold,
// holding at most limit paths.
func NewMerger(quiet, hold time.Duration, limit int) *Merger {
	return &Merger{quiet: quiet, hold: hold, limit: limit, groups: map[string]*group{}}
}

// Add records e, received at now. It returns the changes that must be
// reported right away: a pending change by another process on the same
// path, or the oldest change when the limit is reached.
func (m *Merger) Add(e Event, now time.Time) []Event {
	var out []Event
	g := m.groups[e.Path]
	contended := false
	if g != nil && !sameActor(g.ev, e) {
		g.contended = true
		out = append(out, m.take(e.Path))
		g, contended = nil, true
	}

	// A rename brings the source's pending events along (sed's temp file).
	var src *group
	if e.Op == OpRename && e.From != "" && e.From != e.Path {
		if s := m.groups[e.From]; s != nil && sameActor(s.ev, e) {
			src = s
			delete(m.groups, e.From)
		}
	}

	if g == nil {
		if len(m.groups) >= m.limit {
			out = append(out, m.take(m.oldest()))
		}
		g = &group{ev: e, first: now, seen: map[Op]bool{}, contended: contended}
		if src != nil {
			// The change starts when the temp file was created.
			g.ev.Time, g.first = src.ev.Time, src.first
			if g.ev.Cmdline == "" {
				g.ev.Cmdline = src.ev.Cmdline
			}
		}
		m.groups[e.Path] = g
	}
	if src != nil {
		for _, op := range src.ops {
			g.add(op)
		}
		for op := range src.seen {
			g.seen[op] = true
		}
		g.replaced = g.replaced || src.seen[OpCreate]
		mergeAttrs(&g.ev, src.ev)
	}
	g.add(e.Op)
	g.last = now
	if e.Op == OpRename || e.Op == OpLink {
		g.ev.From = e.From
	}
	if g.ev.Cmdline == "" {
		g.ev.Cmdline = e.Cmdline
	}
	mergeAttrs(&g.ev, e)
	return out
}

// Due returns the changes whose path has been quiet for the merge window,
// or held for MergeHold, by now.
func (m *Merger) Due(now time.Time) []Event {
	var paths []string
	for p, g := range m.groups {
		if now.Sub(g.last) >= m.quiet || now.Sub(g.first) >= m.hold {
			paths = append(paths, p)
		}
	}
	return m.takeAll(paths)
}

// Drain returns every pending change (on shutdown).
func (m *Merger) Drain() []Event {
	paths := make([]string, 0, len(m.groups))
	for p := range m.groups {
		paths = append(paths, p)
	}
	return m.takeAll(paths)
}

// Pending reports whether changes are held.
func (m *Merger) Pending() bool { return len(m.groups) > 0 }

// takeAll removes and summarizes the given paths, in the order the changes
// started.
func (m *Merger) takeAll(paths []string) []Event {
	sort.Slice(paths, func(i, j int) bool {
		a, b := m.groups[paths[i]], m.groups[paths[j]]
		if !a.first.Equal(b.first) {
			return a.first.Before(b.first)
		}
		return paths[i] < paths[j]
	})
	out := make([]Event, 0, len(paths))
	for _, p := range paths {
		out = append(out, m.take(p))
	}
	return out
}

func (m *Merger) take(path string) Event {
	g := m.groups[path]
	delete(m.groups, path)
	return g.summary()
}

func (m *Merger) oldest() string {
	var path string
	var first time.Time
	for p, g := range m.groups {
		if path == "" || g.first.Before(first) || (g.first.Equal(first) && p < path) {
			path, first = p, g.first
		}
	}
	return path
}

// add records op; the summary relies on seen and lastOp, never on the
// capped list.
func (g *group) add(op Op) {
	g.seen[op] = true
	g.lastOp = op
	if n := len(g.ops); (n == 0 || g.ops[n-1] != op) && n < maxOps {
		g.ops = append(g.ops, op)
	}
}

// summary is the change as one Event: Op says what happened to the path
// overall, Ops lists every operation in order.
func (g *group) summary() Event {
	e := g.ev
	e.Ops = g.ops
	e.contended = g.contended
	has := func(op Op) bool { return g.seen[op] }
	switch {
	case g.lastOp == OpDelete:
		e.Op = OpDelete
	case g.replaced:
		// New content saved atomically; the temp file's name is noise.
		e.Op, e.From = OpWrite, ""
	case has(OpRename):
		e.Op = OpRename
	case has(OpLink):
		e.Op = OpLink
	case has(OpCreate):
		e.Op = OpCreate
	case has(OpWrite):
		e.Op = OpWrite
	case has(OpTrunc):
		e.Op = OpTrunc
	case has(OpChown):
		e.Op = OpChown
	default:
		e.Op = OpChmod
	}
	if e.Op != OpRename && e.Op != OpLink && e.Op != OpDelete {
		e.From = ""
	}
	return e
}

// mergeAttrs keeps the latest mode and owner seen in the change.
func mergeAttrs(dst *Event, e Event) {
	if e.Mode != nil {
		dst.Mode = e.Mode
	}
	if e.NewOwner != nil {
		dst.NewOwner = e.NewOwner
	}
	if e.NewGroup != nil {
		dst.NewGroup = e.NewGroup
	}
}

func sameActor(a, b Event) bool {
	if a.PID != b.PID || a.EUID != b.EUID || (a.LoginUID == nil) != (b.LoginUID == nil) {
		return false
	}
	return a.LoginUID == nil || *a.LoginUID == *b.LoginUID
}
