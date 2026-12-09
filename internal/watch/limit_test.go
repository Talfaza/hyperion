package watch

import (
	"fmt"
	"testing"
	"time"
)

func change(comm, path string, euid uint32) Event {
	login := uint32(1000)
	return Event{Op: OpWrite, Path: path, Comm: comm, EUID: euid, LoginUID: &login, PID: 77}
}

func TestLimiterSummarizesAFlood(t *testing.T) {
	l := NewLimiter(3, 10*time.Second)
	shown := 0
	for i := range 100 {
		e := change("rsync", fmt.Sprintf("/etc/app/conf.d/f%d", i), 0)
		e.Time = at(i)
		ok, out := l.Allow(e, at(i))
		if len(out) != 0 {
			t.Fatalf("summary before the window ended: %+v", out)
		}
		if ok {
			shown++
		}
	}
	if shown != 3 || !l.Pending() {
		t.Fatalf("shown %d, pending %v; want 3 and a pending summary", shown, l.Pending())
	}
	if out := l.Due(at(9000)); len(out) != 0 {
		t.Fatalf("summary before the window ended: %+v", out)
	}
	out := l.Due(at(10_000))
	if len(out) != 1 {
		t.Fatalf("got %d summaries, want 1", len(out))
	}
	s := out[0]
	if s.Op != OpSuppressed || s.Suppressed != 97 || s.Path != "/etc/app/conf.d" || s.Comm != "rsync" || !s.Time.Equal(at(3)) {
		t.Errorf("summary = %s %s ×%d by %s at %v", s.Op, s.Path, s.Suppressed, s.Comm, s.Time)
	}
	if l.Pending() || len(l.buckets) != 0 {
		t.Error("the actor should be forgotten after its summary")
	}
}

// Flooding first can't hide an edit to a critical file.
func TestLimiterNeverHidesCriticalPaths(t *testing.T) {
	l := NewLimiter(1, 10*time.Second)
	l.Allow(change("sh", "/etc/a", 0), at(0))
	l.Allow(change("sh", "/etc/b", 0), at(1)) // over budget from here
	for _, p := range []string{"/etc/shadow", "/etc/sudoers.d/90-x", "/etc/ssh/sshd_config", "/root/.ssh/authorized_keys",
		"/etc/cron.d/job", "/etc/crontab", "/etc/pam.d/sshd", "/etc/ld.so.preload", "/etc/passwd-"} {
		if ok, _ := l.Allow(change("sh", p, 0), at(2)); !ok {
			t.Errorf("%s was rate limited", p)
		}
	}
	// A rename away from a critical path counts too.
	mv := change("sh", "/etc/x", 0)
	mv.Op, mv.From = OpRename, "/etc/sudoers.d/admins"
	if ok, _ := l.Allow(mv, at(3)); !ok {
		t.Error("rename of a critical file was rate limited")
	}
}

func TestLimiterActors(t *testing.T) {
	l := NewLimiter(1, 10*time.Second)
	l.Allow(change("rsync", "/etc/a", 0), at(0))
	// Other command, other user, other login: separate budgets.
	other := change("rsync", "/etc/b", 0)
	login := uint32(1001)
	other.LoginUID = &login
	for _, e := range []Event{change("dpkg", "/etc/b", 0), change("rsync", "/etc/b", 1000), other} {
		if ok, _ := l.Allow(e, at(1)); !ok {
			t.Errorf("%s euid %d login %d shares rsync's budget", e.Comm, e.EUID, *e.LoginUID)
		}
	}
	// Same command and users, another pid (a shell loop): the same actor.
	again := change("rsync", "/etc/c", 0)
	again.PID = 78
	if ok, _ := l.Allow(again, at(2)); ok {
		t.Error("a new pid of the same command escaped the limit")
	}
}

func TestLimiterNewWindowReportsThePrevious(t *testing.T) {
	l := NewLimiter(1, 10*time.Second)
	l.Allow(change("sh", "/etc/a", 0), at(0))
	l.Allow(change("sh", "/usr/local/bin/x", 0), at(1))
	l.Allow(change("sh", "/etc/b", 0), at(2))
	ok, out := l.Allow(change("sh", "/etc/c", 0), at(10_500))
	if !ok || len(out) != 1 || out[0].Suppressed != 2 || out[0].Path != "/" {
		t.Fatalf("new window: shown %v, summaries %+v; want shown and one summary of 2 under /", ok, out)
	}
}

func TestLimiterBoundsActors(t *testing.T) {
	l := NewLimiter(1, 10*time.Second)
	for i := range maxActors + 500 {
		l.Allow(change(fmt.Sprintf("p%d", i), "/etc/x", 0), at(0))
	}
	if len(l.buckets) > maxActors+1 {
		t.Fatalf("%d buckets, want at most %d", len(l.buckets), maxActors+1)
	}
	// The overflow actors share one budget: only the first is shown.
	if !l.Pending() {
		t.Error("actors past the cap should share a limited bucket")
	}
}

func TestLimiterDrain(t *testing.T) {
	l := NewLimiter(1, 10*time.Second)
	for _, c := range []struct {
		comm, path string
		ms         int
	}{{"a", "/etc/1", 0}, {"a", "/etc/2", 5}, {"b", "/etc/3", 1}, {"b", "/etc/4", 2}} {
		e := change(c.comm, c.path, 0)
		e.Time = at(c.ms)
		l.Allow(e, at(c.ms))
	}
	got := l.Drain()
	if len(got) != 2 || got[0].Comm != "b" || got[1].Comm != "a" {
		t.Fatalf("Drain = %+v, want b's then a's summary (by time)", got)
	}
}

func TestCommonDir(t *testing.T) {
	for _, c := range [][3]string{
		{"/etc/a/b", "/etc/a/c", "/etc/a"},
		{"/etc/a", "/etc/a", "/etc/a"},
		{"/etc", "/usr/local/bin", "/"},
		{"/etc/ab", "/etc/a", "/etc"},
		{"/aa", "/bb", "/"},
	} {
		if got := commonDir(c[0], c[1]); got != c[2] {
			t.Errorf("commonDir(%q, %q) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}
