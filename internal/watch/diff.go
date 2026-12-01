package watch

import (
	"bytes"
	"fmt"
	"strings"
)

const (
	// diffContext is the number of unchanged lines shown around a change.
	diffContext = 2
	// maxDiffCells bounds the LCS table (one byte per cell). Edits whose
	// changed region is larger are shown as the whole region replaced:
	// still a correct diff, just not a minimal one.
	maxDiffCells = 4 << 20
)

type lineOp struct {
	kind byte // ' ', '-' or '+'
	line []byte
}

// unifiedDiff returns old → new in unified format ("@@ -a,b +c,d @@" hunks
// with diffContext lines of context), or "" when they are equal.
func unifiedDiff(old, new []byte) string {
	if bytes.Equal(old, new) {
		return ""
	}
	return renderHunks(diffLines(splitLines(old), splitLines(new)))
}

// splitLines splits after each '\n'; a last line without one is kept as is.
func splitLines(b []byte) [][]byte {
	var lines [][]byte
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			lines = append(lines, b)
			break
		}
		lines = append(lines, b[:i+1])
		b = b[i+1:]
	}
	return lines
}

// diffLines trims the common prefix and suffix, then aligns the rest with
// a longest-common-subsequence table. Config edits are small, so the table
// is usually a few cells.
func diffLines(a, b [][]byte) []lineOp {
	pre := 0
	for pre < len(a) && pre < len(b) && bytes.Equal(a[pre], b[pre]) {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && bytes.Equal(a[len(a)-1-suf], b[len(b)-1-suf]) {
		suf++
	}
	ops := make([]lineOp, 0, len(a)+len(b))
	for _, l := range a[:pre] {
		ops = append(ops, lineOp{' ', l})
	}
	ops = append(ops, lcs(a[pre:len(a)-suf], b[pre:len(b)-suf])...)
	for _, l := range a[len(a)-suf:] {
		ops = append(ops, lineOp{' ', l})
	}
	return ops
}

func lcs(a, b [][]byte) []lineOp {
	n, m := len(a), len(b)
	var ops []lineOp
	if n == 0 || m == 0 || (n+1)*(m+1) > maxDiffCells {
		for _, l := range a {
			ops = append(ops, lineOp{'-', l})
		}
		for _, l := range b {
			ops = append(ops, lineOp{'+', l})
		}
		return ops
	}
	// Suffix LCS lengths, capped at 255: only the comparison between two
	// neighbours matters, and a cap keeps the table one byte per cell.
	// Saturation can make a tie of two long runs pick a non-minimal path;
	// the diff stays correct.
	w := m + 1
	t := make([]uint8, (n+1)*w)
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			switch {
			case bytes.Equal(a[i], b[j]):
				v := t[(i+1)*w+j+1]
				if v < 255 {
					v++
				}
				t[i*w+j] = v
			case t[(i+1)*w+j] >= t[i*w+j+1]:
				t[i*w+j] = t[(i+1)*w+j]
			default:
				t[i*w+j] = t[i*w+j+1]
			}
		}
	}
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case bytes.Equal(a[i], b[j]):
			ops = append(ops, lineOp{' ', a[i]})
			i++
			j++
		case t[(i+1)*w+j] >= t[i*w+j+1]:
			ops = append(ops, lineOp{'-', a[i]})
			i++
		default:
			ops = append(ops, lineOp{'+', b[j]})
			j++
		}
	}
	for ; i < n; i++ {
		ops = append(ops, lineOp{'-', a[i]})
	}
	for ; j < m; j++ {
		ops = append(ops, lineOp{'+', b[j]})
	}
	return ops
}

// renderHunks groups changes closer than 2*diffContext lines into hunks.
func renderHunks(ops []lineOp) string {
	var sb strings.Builder
	i := 0
	oldLine, newLine := 1, 1 // line numbers at ops[i]
	for i < len(ops) {
		if ops[i].kind == ' ' {
			i, oldLine, newLine = i+1, oldLine+1, newLine+1
			continue
		}
		// Hunk start: back up over leading context.
		start := i
		for k := 0; k < diffContext && start > 0 && ops[start-1].kind == ' '; k++ {
			start--
		}
		hOld, hNew := oldLine-(i-start), newLine-(i-start)
		// Extend while the next change is within 2*diffContext lines.
		end := i
		for end < len(ops) {
			if ops[end].kind != ' ' {
				end++
				continue
			}
			run := end
			for run < len(ops) && ops[run].kind == ' ' {
				run++
			}
			if run == len(ops) || run-end > 2*diffContext {
				end = min(end+diffContext, run)
				break
			}
			end = run
		}
		nOld, nNew := 0, 0
		for _, op := range ops[start:end] {
			if op.kind != '+' {
				nOld++
			}
			if op.kind != '-' {
				nNew++
			}
		}
		fmt.Fprintf(&sb, "@@ -%s +%s @@\n", hunkRange(hOld, nOld), hunkRange(hNew, nNew))
		for _, op := range ops[start:end] {
			sb.WriteByte(op.kind)
			if bytes.HasSuffix(op.line, []byte("\n")) {
				sb.Write(op.line)
			} else {
				sb.Write(op.line)
				sb.WriteString("\n\\ No newline at end of file\n")
			}
		}
		oldLine, newLine = hOld+nOld, hNew+nNew
		i = end
	}
	return sb.String()
}

// hunkRange formats a hunk side as diff -u does: "l" for one line,
// "l,n" otherwise, and "l-1,0" for an empty side.
func hunkRange(start, n int) string {
	switch n {
	case 0:
		return fmt.Sprintf("%d,0", start-1)
	case 1:
		return fmt.Sprint(start)
	}
	return fmt.Sprintf("%d,%d", start, n)
}
