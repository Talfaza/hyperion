package watch

import (
	"sort"
	"strings"
	"time"
)

// Rate limiting keeps one busy process (a backup, a package manager, a
// runaway script) from burying everything else. Past its budget, an
// actor's changes are counted instead of shown, and one summary is
// reported when its window ends. Changes to critical paths are always shown
// and never use up the budget, so flooding first cannot hide an edit to
// /etc/shadow or sshd_config.
const (
	// RateWindow is the period a rate limit budget covers.
	RateWindow = 10 * time.Second
	// maxActors caps the actors tracked; past it, new actors share one
	// bucket, so many distinct process names cannot grow memory.
	maxActors = 4096
)

// criticalPrefixes are never rate limited: account databases, privilege,
// remote access, scheduled jobs, authentication modules, the loader.
var criticalPrefixes = []string{
	"/etc/shadow", "/etc/gshadow", "/etc/passwd", "/etc/group",
	"/etc/sudoers", "/etc/ssh/", "/root/.ssh/",
	"/etc/cron", "/etc/anacrontab", "/etc/pam.d/", "/etc/security/",
	"/etc/ld.so.preload", "/etc/systemd/system/",
}

func criticalPath(path string) bool {
	for _, p := range criticalPrefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// actorKey identifies who makes changes across short-lived processes: a
// shell loop spawning one `touch` per file is still one actor.
type actorKey struct {
	comm      string
	euid      uint32
	loginUID  uint32
	overflown bool // the shared bucket past maxActors
}

type bucket struct {
	start      time.Time
	shown      int
	suppressed int
	first      Event  // the first change not shown, for the summary
	dir        string // deepest directory holding every change not shown
}

// Limiter shows at most max changes per actor per window. It is not safe
// for concurrent use; times are passed in so tests can drive it.
type Limiter struct {
	max     int
	window  time.Duration
	buckets map[actorKey]*bucket
}

// NewLimiter shows at most max changes per actor per window.
func NewLimiter(max int, window time.Duration) *Limiter {
	return &Limiter{max: max, window: window, buckets: map[actorKey]*bucket{}}
}

func keyOf(e Event) actorKey {
	k := actorKey{comm: e.Comm, euid: e.EUID, loginUID: auditUIDUnset}
	if e.LoginUID != nil {
		k.loginUID = *e.LoginUID
	}
	return k
}

// Allow reports whether e should be shown. out holds the summary of the
// actor's previous window when e starts a new one.
func (l *Limiter) Allow(e Event, now time.Time) (show bool, out []Event) {
	if criticalPath(e.Path) || (e.From != "" && criticalPath(e.From)) {
		return true, nil
	}
	k := keyOf(e)
	b := l.buckets[k]
	if b == nil {
		if len(l.buckets) >= maxActors {
			k = actorKey{overflown: true}
			b = l.buckets[k]
		}
		if b == nil {
			b = &bucket{start: now}
			l.buckets[k] = b
		}
	}
	if now.Sub(b.start) >= l.window {
		if s, ok := b.summary(); ok {
			out = append(out, s)
		}
		*b = bucket{start: now}
	}
	if b.shown < l.max {
		b.shown++
		return true, out
	}
	if b.suppressed == 0 {
		b.first, b.dir = e, dirOf(e.Path)
	} else {
		b.dir = commonDir(b.dir, dirOf(e.Path))
	}
	b.suppressed++
	return false, out
}

// Due returns the summaries of windows that ended by now, and forgets
// actors that have been idle for a whole window.
func (l *Limiter) Due(now time.Time) []Event {
	var out []Event
	for k, b := range l.buckets {
		if now.Sub(b.start) < l.window {
			continue
		}
		if s, ok := b.summary(); ok {
			out = append(out, s)
		}
		delete(l.buckets, k)
	}
	sortByTime(out)
	return out
}

// Drain returns every pending summary (on shutdown).
func (l *Limiter) Drain() []Event {
	var out []Event
	for k, b := range l.buckets {
		if s, ok := b.summary(); ok {
			out = append(out, s)
		}
		delete(l.buckets, k)
	}
	sortByTime(out)
	return out
}

// Pending reports whether any changes are waiting to be summarized.
func (l *Limiter) Pending() bool {
	for _, b := range l.buckets {
		if b.suppressed > 0 {
			return true
		}
	}
	return false
}

// summary is the Event reporting the changes that were not shown: the
// first one's time and attribution, the directory holding them all, and
// how many there were.
func (b *bucket) summary() (Event, bool) {
	if b.suppressed == 0 {
		return Event{}, false
	}
	e := b.first
	e.Op, e.Path, e.From, e.Suppressed = OpSuppressed, b.dir, "", b.suppressed
	e.Ops, e.Diff, e.DiffNote, e.Mode, e.NewOwner, e.NewGroup = nil, "", "", nil, nil, nil
	return e, true
}

func dirOf(path string) string {
	if i := strings.LastIndexByte(path, '/'); i > 0 {
		return path[:i]
	}
	return "/"
}

// commonDir is the deepest directory containing both a and b.
func commonDir(a, b string) string {
	for a != b {
		if len(a) > len(b) {
			a = dirOf(a)
		} else {
			b = dirOf(b)
		}
	}
	return a
}

func sortByTime(es []Event) {
	sort.Slice(es, func(i, j int) bool {
		if !es[i].Time.Equal(es[j].Time) {
			return es[i].Time.Before(es[j].Time)
		}
		return es[i].Path < es[j].Path
	})
}
