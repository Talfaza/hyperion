package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/colorprofile"
	"github.com/spf13/cobra"

	"charm.land/lipgloss/v2"

	"github.com/Talfaza/hyperion/internal/report"
	"github.com/Talfaza/hyperion/internal/watch"
)

func newWatchCmd() *cobra.Command {
	var format string
	var duration time.Duration
	var paths []string
	var noMerge, noDiff bool
	var rateLimit int
	var stateDir string
	cmd := &cobra.Command{
		Use:   "watch",
		Short: "Report changes to watched files live, with who made them (experimental, eBPF)",
		Long: "Stream changes to watched files as they happen, with who made them:\n" +
			"writes, creations, renames, hard links, deletions, chmod, chown and\n" +
			"truncation.\n" +
			"The events of one change (an editor's temp file, write and rename) are\n" +
			"reported together once the file has been quiet for 200ms, with a diff\n" +
			"of the file's content against what it was when watch started.\n" +
			"Shadow files and private keys are never shown, only that they changed;\n" +
			"secrets in other files and in command lines (password = …, tokens,\n" +
			"user:pass@ in URLs) are shown as [REDACTED:…], a per-run keyed hash.\n" +
			"Experimental. Uses observe-only eBPF programs; needs root and a kernel\n" +
			"with BTF (5.10+; chmod/chown/truncate need 5.12+).",
		Example: "  sudo hyperion-trace watch\n" +
			"  sudo hyperion-trace watch --paths /etc,/opt/app/config\n" +
			"  sudo hyperion-trace watch --format json --duration 30s",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if format != "table" && format != "json" {
				return fmt.Errorf("invalid --format %q: want table or json", format)
			}
			if duration < 0 {
				return fmt.Errorf("invalid --duration %s", duration)
			}
			if os.Geteuid() != 0 {
				return watch.ErrNotPrivileged
			}
			ctx := cmd.Context()
			if duration > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, duration)
				defer cancel()
			}
			out := cmd.OutOrStdout()
			enc := json.NewEncoder(out)
			w := colorprofile.NewWriter(out, os.Environ())
			names := newUserNames()
			warn := func(msg string) { fmt.Fprintln(os.Stderr, "warning: "+msg) }
			shown := paths
			if len(shown) == 0 {
				shown = watch.DefaultPaths
			}
			// "ready" goes to stderr in every format, once the hooks are
			// attached, so scripts know when changes start being recorded.
			ready := func() {
				fmt.Fprintf(os.Stderr, "ready: watching %s (Ctrl+C to stop)\n", strings.Join(shown, ", "))
			}
			if rateLimit < 0 {
				return fmt.Errorf("invalid --rate-limit %d", rateLimit)
			}
			if stateDir != "" && (noMerge || noDiff) {
				return errors.New("--state-dir keeps the diff baseline: it can't be used with --no-merge or --no-diff")
			}
			opt := watch.Options{Paths: paths, Warn: warn, Ready: ready, Merge: mergeWindow, Diff: !noDiff,
				RateLimit: rateLimit, StateDir: stateDir}
			if noMerge {
				opt.Merge, opt.Diff = 0, false
			}
			st, err := watch.Run(ctx, opt, func(e watch.Event) {
				if format == "json" {
					_ = enc.Encode(e)
					return
				}
				fmt.Fprintln(w, formatEvent(e, names))
			})
			if errors.Is(err, watch.ErrNotPrivileged) {
				return err
			}
			if err != nil {
				return err
			}
			if st.Dropped > 0 {
				warn(fmt.Sprintf("%d events lost in total (ring buffer full)", st.Dropped))
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&format, "format", "f", "table", "output format: table or json (one object per line)")
	cmd.Flags().DurationVar(&duration, "duration", 0, "stop after this long (default: until Ctrl+C)")
	cmd.Flags().StringSliceVar(&paths, "paths", nil, "directories to watch (default: "+strings.Join(watch.DefaultPaths, ",")+")")
	cmd.Flags().BoolVar(&noMerge, "no-merge", false, "report every raw event instead of one line per change (implies --no-diff)")
	cmd.Flags().BoolVar(&noDiff, "no-diff", false, "don't show what changed in the file's content")
	cmd.Flags().StringVar(&stateDir, "state-dir", "", "keep the baseline here across restarts and report changes made while watch was not running\n(e.g. /var/lib/hyperion/watch; root-only, created 0700; the only thing watch writes)")
	cmd.Flags().IntVar(&rateLimit, "rate-limit", 50, "changes shown per process every 10s before the rest are summarized (0: no limit); critical files are always shown")
	return cmd
}

// mergeWindow is how long a file must be quiet before its change is shown.
const mergeWindow = 200 * time.Millisecond

var (
	watchTime = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	watchOp   = lipgloss.NewStyle().Foreground(lipgloss.Color("3")).Bold(true)
	watchPath = lipgloss.NewStyle().Bold(true)
	diffDel   = lipgloss.NewStyle().Foreground(lipgloss.Color("1"))
	diffAdd   = lipgloss.NewStyle().Foreground(lipgloss.Color("2"))
	diffHunk  = lipgloss.NewStyle().Foreground(lipgloss.Color("6"))
)

const (
	// diffIndent lines the diff up under the path, past the time column.
	diffIndent = "             "
	// maxDiffLines caps the changed lines shown per event in the table;
	// --format json has the whole diff.
	maxDiffLines = 20
)

func formatEvent(e watch.Event, names *userNames) string {
	who := names.name(e.EUID)
	if e.LoginUID != nil && *e.LoginUID != e.EUID {
		who = names.name(*e.LoginUID) + " → " + who
	}
	by := ""
	if e.Offline {
		by = "while watch was not running (after " + e.NotBefore.Local().Format("2006-01-02 15:04:05") + "), by an unknown process"
	}
	// Everything below comes from the watched system: sanitize it.
	what := watchPath.Render(report.Sanitize(e.Path))
	switch {
	case (e.Op == watch.OpRename || e.Op == watch.OpLink) && e.From != "":
		what = report.Sanitize(e.From) + " → " + what
	case e.Op == watch.OpRename || e.Op == watch.OpLink:
		what = "(from outside watched paths) → " + what
	case e.Op == watch.OpSuppressed:
		what += fmt.Sprintf(" %d more changes not shown (rate limit)", e.Suppressed)
	}
	// Mode and owner changes are shown whatever the change's main op is: a
	// merged write + chmod must not hide the chmod.
	if e.Mode != nil {
		what += fmt.Sprintf(" mode %04o", *e.Mode)
	}
	if e.NewOwner != nil || e.NewGroup != nil {
		owner := "-"
		if e.NewOwner != nil {
			owner = names.name(*e.NewOwner)
		}
		group := "-"
		if e.NewGroup != nil {
			group = strconv.FormatUint(uint64(*e.NewGroup), 10)
		}
		what += " owner " + owner + ":" + group
	}
	if len(e.Ops) > 1 {
		ops := make([]string, len(e.Ops))
		for i, op := range e.Ops {
			ops[i] = string(op)
		}
		what += watchTime.Render(" (" + strings.Join(ops, ", ") + ")")
	}
	process := report.Sanitize(e.Comm)
	if e.Cmdline != "" {
		process = report.Sanitize(e.Cmdline)
		if len(process) > 80 {
			process = process[:79] + "…"
		}
	}
	if by == "" {
		by = fmt.Sprintf("by %s · %s (pid %d, parent %d)", who, process, e.PID, e.PPID)
	}
	line := fmt.Sprintf("%s %-9s %s  %s",
		watchTime.Render(e.Time.Format("15:04:05.000")),
		watchOp.Render(string(e.Op)),
		what,
		watchTime.Render(by))
	return line + formatDiff(e)
}

// formatDiff renders the event's diff (or the note saying why there is
// none) indented under the event line.
func formatDiff(e watch.Event) string {
	if e.Diff == "" {
		if e.DiffNote == "" {
			return ""
		}
		return "\n" + diffIndent + watchTime.Render(e.DiffNote)
	}
	var sb strings.Builder
	lines := strings.Split(strings.TrimSuffix(e.Diff, "\n"), "\n")
	changed, hidden := 0, 0
	for _, l := range lines {
		isChange := strings.HasPrefix(l, "-") || strings.HasPrefix(l, "+")
		if isChange {
			changed++
		}
		if changed > maxDiffLines {
			if isChange {
				hidden++
			}
			continue
		}
		// File content is untrusted: sanitize every line.
		l = report.Sanitize(l)
		switch {
		case strings.HasPrefix(l, "@@"):
			l = diffHunk.Render(l)
		case strings.HasPrefix(l, "-"):
			l = diffDel.Render(l)
		case strings.HasPrefix(l, "+"):
			l = diffAdd.Render(l)
		default:
			l = watchTime.Render(l)
		}
		sb.WriteString("\n" + diffIndent + l)
	}
	if hidden > 0 {
		sb.WriteString("\n" + diffIndent + watchTime.Render(fmt.Sprintf("… %d more changed lines (--format json has the full diff)", hidden)))
	}
	return sb.String()
}

// userNames caches uid → name lookups (from /etc/passwd via os/user).
type userNames struct{ cache map[uint32]string }

func newUserNames() *userNames { return &userNames{cache: map[uint32]string{}} }

func (u *userNames) name(uid uint32) string {
	if n, ok := u.cache[uid]; ok {
		return n
	}
	n := strconv.FormatUint(uint64(uid), 10)
	if usr, err := user.LookupId(n); err == nil {
		n = report.Sanitize(usr.Username)
	}
	u.cache[uid] = n
	return n
}
