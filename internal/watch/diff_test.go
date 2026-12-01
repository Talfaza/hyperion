package watch

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

var diffCases = map[string][2]string{
	"one line changed": {
		"Port 22\nPermitRootLogin no\nPasswordAuthentication no\nX11Forwarding no\nUsePAM yes\n",
		"Port 22\nPermitRootLogin no\nPasswordAuthentication yes\nX11Forwarding no\nUsePAM yes\n",
	},
	"empty to content": {"", "a\nb\nc\n"},
	"content to empty": {"a\nb\n", ""},
	"append":           {"a\nb\nc\nd\ne\n", "a\nb\nc\nd\ne\nf\n"},
	"prepend":          {"b\nc\nd\ne\n", "a\nb\nc\nd\ne\n"},
	"two hunks": {
		"1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n",
		"1\nTWO\n3\n4\n5\n6\n7\n8\n9\n10\nELEVEN\n12\n",
	},
	"close changes merge": {
		"1\n2\n3\n4\n5\n6\n7\n",
		"1\nx\n3\n4\n5\ny\n7\n",
	},
	"no trailing newline":  {"a\nb", "a\nc"},
	"newline added at end": {"a\nb", "a\nb\n"},
	"crlf":                 {"a\r\nb\r\n", "a\r\nB\r\n"},
}

// TestUnifiedDiffMatchesGNUDiff compares hunks with `diff -U2`.
func TestUnifiedDiffMatchesGNUDiff(t *testing.T) {
	gnu, err := exec.LookPath("diff")
	if err != nil {
		t.Skip("diff not installed")
	}
	dir := t.TempDir()
	for name, c := range diffCases {
		a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
		if err := os.WriteFile(a, []byte(c[0]), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(b, []byte(c[1]), 0o600); err != nil {
			t.Fatal(err)
		}
		out, _ := exec.Command(gnu, "-U2", a, b).Output() // exit 1 means "differ"
		// Drop the ---/+++ header lines.
		want := string(out)
		for range 2 {
			if i := strings.IndexByte(want, '\n'); i >= 0 {
				want = want[i+1:]
			}
		}
		if got := unifiedDiff([]byte(c[0]), []byte(c[1])); got != want {
			t.Errorf("%s:\ngot:\n%s\nwant (diff -U2):\n%s", name, got, want)
		}
	}
}

func TestUnifiedDiffEqual(t *testing.T) {
	if d := unifiedDiff([]byte("same\n"), []byte("same\n")); d != "" {
		t.Errorf("equal inputs gave %q", d)
	}
}

// A changed region too large for the LCS table is shown as replaced.
func TestUnifiedDiffLargeRegion(t *testing.T) {
	var a, b strings.Builder
	for i := range 3000 {
		fmt.Fprintf(&a, "old %d\n", i)
		fmt.Fprintf(&b, "new %d\n", i)
	}
	d := unifiedDiff([]byte(a.String()), []byte(b.String()))
	if !strings.HasPrefix(d, "@@ -1,3000 +1,3000 @@\n") {
		t.Fatalf("header = %q", d[:min(len(d), 40)])
	}
	if got, err := applyDiff([]byte(a.String()), d); err != nil || got != b.String() {
		t.Fatalf("patch does not reproduce the new file: %v", err)
	}
}

func FuzzUnifiedDiff(f *testing.F) {
	for _, c := range diffCases {
		f.Add([]byte(c[0]), []byte(c[1]))
	}
	f.Fuzz(func(t *testing.T, a, b []byte) {
		d := unifiedDiff(a, b)
		if (d == "") != bytes.Equal(a, b) {
			t.Fatalf("empty diff = %v for equal = %v", d == "", bytes.Equal(a, b))
		}
		got, err := applyDiff(a, d)
		if err != nil {
			t.Fatalf("%v\ndiff:\n%s", err, d)
		}
		if got != string(b) {
			t.Fatalf("patch gives %q, want %q\ndiff:\n%s", got, b, d)
		}
	})
}

// applyDiff applies a unified diff (as unifiedDiff writes it) to old,
// checking every context and removed line against old.
func applyDiff(old []byte, diff string) (string, error) {
	src := splitLines(old)
	var out strings.Builder
	pos := 0 // next unconsumed line of src
	lines := splitLines([]byte(diff))
	for i := 0; i < len(lines); {
		h := string(lines[i])
		if !strings.HasPrefix(h, "@@ -") {
			return "", fmt.Errorf("line %d: want hunk header, got %q", i, h)
		}
		oldStart, _, err := parseRange(strings.Fields(h)[1][1:])
		if err != nil {
			return "", err
		}
		// Copy the untouched lines before the hunk.
		first := oldStart - 1
		if oldStart == 0 || strings.HasSuffix(strings.Fields(h)[1], ",0") {
			first = oldStart // empty old side: the hunk goes after line oldStart
		}
		if first < pos || first > len(src) {
			return "", fmt.Errorf("hunk %q out of order", h)
		}
		for ; pos < first; pos++ {
			out.Write(src[pos])
		}
		i++
		for i < len(lines) && !bytes.HasPrefix(lines[i], []byte("@@")) {
			l := lines[i]
			i++
			kind, text := l[0], l[1:]
			noEOL := i < len(lines) && bytes.HasPrefix(lines[i], []byte(`\ No newline`))
			if noEOL {
				text = bytes.TrimSuffix(text, []byte("\n"))
				i++
			}
			switch kind {
			case ' ', '-':
				if pos >= len(src) || !bytes.Equal(src[pos], text) {
					return "", fmt.Errorf("line %d of old does not match %q", pos+1, text)
				}
				pos++
				if kind == ' ' {
					out.Write(text)
				}
			case '+':
				out.Write(text)
			default:
				return "", fmt.Errorf("bad line %q", l)
			}
		}
	}
	for ; pos < len(src); pos++ {
		out.Write(src[pos])
	}
	return out.String(), nil
}

func parseRange(s string) (start, n int, err error) {
	a, b, found := strings.Cut(s, ",")
	if start, err = strconv.Atoi(a); err != nil {
		return 0, 0, err
	}
	n = 1
	if found {
		n, err = strconv.Atoi(b)
	}
	return start, n, err
}
