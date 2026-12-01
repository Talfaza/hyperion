package watch

import (
	"reflect"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 1, 3, 2, 11, 0, time.UTC)

func at(ms int) time.Time { return t0.Add(time.Duration(ms) * time.Millisecond) }

func ev(op Op, path string, pid uint32) Event {
	login := uint32(1000)
	return Event{Op: op, Path: path, PID: pid, EUID: 0, LoginUID: &login, Comm: "sed"}
}

func renamed(from, to string, pid uint32) Event {
	e := ev(OpRename, to, pid)
	e.From = from
	return e
}

// feed adds events at the given millisecond offsets and returns what was
// reported early plus what is due at the end.
func feed(m *Merger, steps []struct {
	ms int
	e  Event
}, endMs int) []Event {
	var out []Event
	for _, s := range steps {
		s.e.Time = at(s.ms)
		out = append(out, m.Add(s.e, at(s.ms))...)
	}
	return append(out, m.Due(at(endMs))...)
}

type step = struct {
	ms int
	e  Event
}

func newTestMerger() *Merger { return NewMerger(200*time.Millisecond, MergeHold, MergeLimit) }

func TestMergeSedInPlace(t *testing.T) {
	m := newTestMerger()
	steps := []step{
		{0, ev(OpCreate, "/etc/ssh/sedX1", 10)},
		{1, ev(OpWrite, "/etc/ssh/sedX1", 10)},
		{2, renamed("/etc/ssh/sedX1", "/etc/ssh/sshd_config", 10)},
	}
	if got := feed(m, steps, 150); len(got) != 0 {
		t.Fatalf("reported before the path was quiet: %+v", got)
	}
	got := m.Due(at(250))
	if len(got) != 1 {
		t.Fatalf("got %d changes, want 1: %+v", len(got), got)
	}
	c := got[0]
	if c.Op != OpWrite || c.Path != "/etc/ssh/sshd_config" || c.From != "" {
		t.Errorf("change = %s %s from %q; want write /etc/ssh/sshd_config, no from", c.Op, c.Path, c.From)
	}
	if want := []Op{OpCreate, OpWrite, OpRename}; !reflect.DeepEqual(c.Ops, want) {
		t.Errorf("ops = %v, want %v", c.Ops, want)
	}
	if !c.Time.Equal(at(0)) {
		t.Errorf("time = %v, want the temp file's creation", c.Time)
	}
	if m.Pending() {
		t.Error("temp file still pending")
	}
}

func TestMergeVimSave(t *testing.T) {
	// vim: move the original to a backup, write a new file, drop the backup.
	m := newTestMerger()
	got := feed(m, []step{
		{0, renamed("/etc/hosts", "/etc/hosts~", 10)},
		{1, ev(OpCreate, "/etc/hosts", 10)},
		{2, ev(OpWrite, "/etc/hosts", 10)},
		{3, ev(OpDelete, "/etc/hosts~", 10)},
	}, 400)
	if len(got) != 2 {
		t.Fatalf("got %d changes, want 2: %+v", len(got), got)
	}
	byPath := map[string]Event{}
	for _, c := range got {
		byPath[c.Path] = c
	}
	if c := byPath["/etc/hosts"]; c.Op != OpCreate {
		t.Errorf("/etc/hosts op = %s, want create", c.Op)
	}
	if c := byPath["/etc/hosts~"]; c.Op != OpDelete || !reflect.DeepEqual(c.Ops, []Op{OpRename, OpDelete}) {
		t.Errorf("/etc/hosts~ = %s %v, want delete [rename delete]", c.Op, c.Ops)
	}
}

func TestMergeRenames(t *testing.T) {
	m := newTestMerger()
	// mv inside the watched tree with nothing pending: a plain rename.
	got := feed(m, []step{{0, renamed("/etc/a.conf", "/etc/b.conf", 10)}}, 300)
	if len(got) != 1 || got[0].Op != OpRename || got[0].From != "/etc/a.conf" {
		t.Errorf("mv: %+v, want rename from /etc/a.conf", got)
	}
	// mv from /tmp: the kernel can't name the source.
	got = feed(m, []step{{0, renamed("", "/etc/c.conf", 10)}}, 300)
	if len(got) != 1 || got[0].Op != OpRename || got[0].From != "" {
		t.Errorf("mv from outside: %+v, want rename with no from", got)
	}
	// A temp file renamed by another process is not folded in.
	got = feed(m, []step{
		{0, ev(OpCreate, "/etc/tmp1", 10)},
		{1, renamed("/etc/tmp1", "/etc/d.conf", 20)},
	}, 300)
	if len(got) != 2 {
		t.Fatalf("other process rename: got %d changes, want 2: %+v", len(got), got)
	}
	if got[0].Path != "/etc/tmp1" || got[0].Op != OpCreate || got[1].Op != OpRename || got[1].From != "/etc/tmp1" {
		t.Errorf("other process rename: %+v", got)
	}
}

func TestMergeKeepsActorsApart(t *testing.T) {
	m := newTestMerger()
	if out := m.Add(ev(OpWrite, "/etc/hosts", 10), at(0)); len(out) != 0 {
		t.Fatalf("first event reported early: %+v", out)
	}
	out := m.Add(ev(OpWrite, "/etc/hosts", 20), at(5))
	if len(out) != 1 || out[0].PID != 10 {
		t.Fatalf("another process's write must flush the first change: %+v", out)
	}
	if !out[0].contended {
		t.Error("a change cut short by another process must be marked contended")
	}
	if got := m.Drain(); len(got) != 1 || !got[0].contended {
		t.Errorf("the second process's change must be marked contended too: %+v", got)
	}
	m.Add(ev(OpWrite, "/etc/hosts", 20), at(5))
	other := ev(OpWrite, "/etc/hosts", 20)
	other.EUID = 1000
	if out := m.Add(other, at(6)); len(out) != 1 || out[0].PID != 20 || out[0].EUID != 0 {
		t.Fatalf("same pid, other euid must not merge: %+v", out)
	}
}

func TestMergeKeepsAttributeChanges(t *testing.T) {
	m := newTestMerger()
	mode := uint32(0o644)
	ch := ev(OpChmod, "/etc/shadow", 10)
	ch.Mode = &mode
	got := feed(m, []step{{0, ev(OpWrite, "/etc/shadow", 10)}, {1, ch}}, 300)
	if len(got) != 1 || got[0].Op != OpWrite || got[0].Mode == nil || *got[0].Mode != 0o644 {
		t.Fatalf("write + chmod: %+v, want write carrying mode 0644", got)
	}
	if want := []Op{OpWrite, OpChmod}; !reflect.DeepEqual(got[0].Ops, want) {
		t.Errorf("ops = %v, want %v", got[0].Ops, want)
	}
}

func TestMergeTransientFileIsStillReported(t *testing.T) {
	m := newTestMerger()
	got := feed(m, []step{
		{0, ev(OpCreate, "/etc/cron.d/x", 10)},
		{1, ev(OpWrite, "/etc/cron.d/x", 10)},
		{2, ev(OpDelete, "/etc/cron.d/x", 10)},
	}, 300)
	if len(got) != 1 || got[0].Op != OpDelete || len(got[0].Ops) != 3 {
		t.Fatalf("create+write+delete: %+v, want one delete with 3 ops", got)
	}
}

func TestMergeHoldCapsABusyFile(t *testing.T) {
	m := newTestMerger()
	var got []Event
	for ms := 0; ms <= 3000; ms += 100 {
		e := ev(OpWrite, "/etc/log.conf", 10)
		got = append(got, m.Add(e, at(ms))...)
		got = append(got, m.Due(at(ms))...)
	}
	if len(got) != 1 {
		t.Fatalf("got %d reports in 3s of writes, want 1 (at the 2s hold)", len(got))
	}
	if !reflect.DeepEqual(got[0].Ops, []Op{OpWrite}) {
		t.Errorf("ops = %v, want repeats collapsed to [write]", got[0].Ops)
	}
	if !m.Pending() {
		t.Error("writes after the hold should start a new change")
	}
}

func TestMergeOpsAreCapped(t *testing.T) {
	m := newTestMerger()
	for i := range 100 {
		op := OpWrite
		if i%2 == 1 {
			op = OpChmod
		}
		m.Add(ev(op, "/etc/x", 10), at(i))
	}
	m.Add(ev(OpDelete, "/etc/x", 10), at(100))
	got := m.Drain()
	if len(got) != 1 || len(got[0].Ops) != maxOps {
		t.Fatalf("got %d changes with %d ops, want 1 with %d", len(got), len(got[0].Ops), maxOps)
	}
	if got[0].Op != OpDelete {
		t.Errorf("op = %s: the cap must not hide the final delete", got[0].Op)
	}
}

func TestMergeLimitAndDrain(t *testing.T) {
	m := NewMerger(200*time.Millisecond, MergeHold, 2)
	m.Add(ev(OpWrite, "/etc/a", 10), at(0))
	m.Add(ev(OpWrite, "/etc/b", 10), at(1))
	out := m.Add(ev(OpWrite, "/etc/c", 10), at(2))
	if len(out) != 1 || out[0].Path != "/etc/a" {
		t.Fatalf("at the limit the oldest must be reported: %+v", out)
	}
	got := m.Drain()
	if len(got) != 2 || got[0].Path != "/etc/b" || got[1].Path != "/etc/c" {
		t.Fatalf("Drain = %+v, want b then c", got)
	}
	if m.Pending() {
		t.Error("pending after Drain")
	}
}

func TestMergeUncontended(t *testing.T) {
	m := newTestMerger()
	m.Add(ev(OpWrite, "/etc/a", 10), at(0))
	m.Add(ev(OpWrite, "/etc/b", 20), at(1))
	for _, c := range m.Drain() {
		if c.contended {
			t.Errorf("%s marked contended: other processes only touched other paths", c.Path)
		}
	}
}
