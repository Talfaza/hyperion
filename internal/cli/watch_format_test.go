package cli

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Talfaza/hyperion/internal/watch"
)

// ansi matches the style sequences lipgloss adds (SGR only).
var ansi = regexp.MustCompile("\x1b\\[[0-9;]*m")

func TestFormatEventKinds(t *testing.T) {
	names := newUserNames()
	login := uint32(0)
	at := time.Date(2026, 12, 9, 3, 2, 11, 0, time.Local)
	cases := map[string]struct {
		e    watch.Event
		want []string
		not  []string
	}{
		"offline change has no process": {
			e: watch.Event{Time: at, Op: watch.OpWrite, Path: "/etc/ssh/sshd_config", Offline: true, NotBefore: at.Add(-time.Hour),
				Diff: "@@ -1 +1 @@\n-PasswordAuthentication no\n+PasswordAuthentication yes\n"},
			want: []string{"while watch was not running (after 2026-12-09 02:02:11)", "unknown process", "+PasswordAuthentication yes"},
			not:  []string{"by root", "pid 0"},
		},
		"suppressed summary": {
			e:    watch.Event{Time: at, Op: watch.OpSuppressed, Path: "/etc/app", Suppressed: 812, Comm: "rsync", LoginUID: &login, PID: 9},
			want: []string{"/etc/app 812 more changes not shown (rate limit)", "rsync"},
		},
		"diff note": {
			e:    watch.Event{Time: at, Op: watch.OpWrite, Path: "/etc/shadow", DiffNote: watch.NoteSensitive, Comm: "passwd"},
			want: []string{"content changed (sensitive file, not shown)"},
		},
		"control characters from the file are stripped": {
			e:    watch.Event{Time: at, Op: watch.OpWrite, Path: "/etc/motd", Diff: "@@ -0,0 +1 @@\n+\x1b[2Jhello\n", Comm: "sh"},
			want: []string{"+[2Jhello"},
			not:  []string{"\x1b[2J"},
		},
	}
	for name, c := range cases {
		raw := formatEvent(c.e, names)
		out := ansi.ReplaceAllString(raw, "")
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: output lacks %q:\n%s", name, w, out)
			}
		}
		for _, n := range c.not {
			if strings.Contains(out, n) || strings.Contains(raw, n) {
				t.Errorf("%s: output contains %q:\n%s", name, n, out)
			}
		}
	}
}
