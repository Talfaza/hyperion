package watch

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// Redaction hides secret values in diffs and command lines before they are
// shown. A value is replaced by [REDACTED:xxxxxx], a keyed hash: the same
// secret shows the same tag within one run (so a reader can tell it
// changed, or didn't) but the tag can't be reversed or compared across
// runs. The rules fail closed: a sensitive key's value is masked unless it
// is plainly not a secret (yes/no, a path, an $ENV reference).
//
// Files that are entirely secret (shadow, private keys) never reach this
// point: the baseline does not keep their content.

// maxRedactLine is the longest line the rules judge; longer lines are
// masked whole.
const maxRedactLine = 4096

type redactRule struct {
	re *regexp.Regexp
	// value is the index of the submatch holding the secret; the text
	// before it (submatches 1..value-1) is kept.
	value int
	// key, when set, is the submatch holding a setting name: the rule only
	// applies when sensitiveKey says that name holds a secret, and leaves
	// plainly non-secret values (yes/no, paths) alone.
	key int
	// tokenOnly rules match well-known secret formats; they are the only
	// ones applied to files that hold no secrets by design.
	tokenOnly bool
}

// value is a quoted string or a run of non-separator characters.
const redactValue = `("[^"]*"|'[^']*'|[^\s,;#=:][^\s,;#]*)`

var redactRules = []redactRule{
	// user:password@ in URLs (any scheme).
	{re: regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.\-]*://[^/\s:@]*:)([^@\s/]+)(@)`), value: 2},
	// HTTP authorization headers and bearer tokens.
	{re: regexp.MustCompile(`(?i)(authorization\s*[:=]\s*(?:(?:bearer|basic|token|digest)\s+)?)(\S+)`), value: 2},
	{re: regexp.MustCompile(`(?i)(\bbearer\s+)([A-Za-z0-9._~+/=\-]{8,})`), value: 2},
	// key = value, key: value, --key=value, "key": "value", export KEY=value.
	{re: regexp.MustCompile(`(["']?([A-Za-z0-9_.\-]+)["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;]+)`), value: 3, key: 2},
	// key value (sshd_config style) at the start of a line.
	{re: regexp.MustCompile(`^(\s*([A-Za-z0-9_.\-]+)\s+)` + redactValue), value: 3, key: 2},
	// --password value on a command line, and .netrc's "machine … password value".
	{re: regexp.MustCompile(`(?i)((?:^|\s)--?(?:password|passwd|passphrase)\s+)` + redactValue), value: 2},
	{re: regexp.MustCompile(`(?i)^(\s*(?:machine|default)\b.*?\bpassword\s+)` + redactValue), value: 2},
	// Well-known token and hash formats, wherever they appear.
	{re: regexp.MustCompile(`()(\b(?:AKIA|ASIA)[0-9A-Z]{16}\b)`), value: 2, tokenOnly: true},                                   // AWS access key id
	{re: regexp.MustCompile(`()(\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b)`), value: 2, tokenOnly: true}, // GitHub
	{re: regexp.MustCompile(`()(\bglpat-[A-Za-z0-9_\-]{20,})`), value: 2, tokenOnly: true},                                     // GitLab
	{re: regexp.MustCompile(`()(\bxox[abprs]-[A-Za-z0-9\-]{10,})`), value: 2, tokenOnly: true},                                 // Slack
	{re: regexp.MustCompile(`()(\bsk-[A-Za-z0-9_\-]{20,})`), value: 2, tokenOnly: true},                                        // API secret keys (sk-…)
	{re: regexp.MustCompile(`()(\beyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)`), value: 2, tokenOnly: true},       // JWT
	{re: regexp.MustCompile(`()(\$(?:1|2[abxy]?|5|6|7|y|gy|sha1|md5)\$[./A-Za-z0-9$]{8,})`), value: 2, tokenOnly: true},        // crypt(3) hashes
	{re: regexp.MustCompile(`()(\bgrub\.pbkdf2\.[A-Za-z0-9.]+)`), value: 2, tokenOnly: true},                                   // GRUB password hash
}

// secretWords make a setting name sensitive wherever they appear in it.
var secretWords = []string{"password", "passwd", "passphrase", "secret", "token", "apikey", "accesskey",
	"privatekey", "credential", "psk"}

// sensitiveKey reports whether a setting name holds a secret: it contains
// one of secretWords (ignoring _ . -), or its last part is "pass" or "pwd"
// (db_pass, SMTP_PWD). PASS_MAX_DAYS, bypass and passim do not.
func sensitiveKey(key string) bool {
	k := strings.ToLower(strings.TrimLeft(key, "-"))
	flat := strings.NewReplacer("_", "", ".", "", "-", "").Replace(k)
	for _, w := range secretWords {
		if strings.Contains(flat, w) {
			return true
		}
	}
	parts := strings.FieldsFunc(k, func(r rune) bool { return r == '_' || r == '.' || r == '-' })
	if len(parts) == 0 {
		return false
	}
	last := parts[len(parts)-1]
	return last == "pass" || last == "pwd"
}

// noSecretFiles hold no secrets by design and are worth reading in full;
// only the token and hash rules apply to them (a legacy /etc/passwd can
// still carry a crypt hash).
func noSecretFile(path string) bool {
	switch filepath.Base(path) {
	case "passwd", "passwd-", "group", "group-", "nsswitch.conf", "login.defs",
		"sshd_config", "ssh_config", "sudoers":
		return true
	}
	dir := filepath.Base(filepath.Dir(path))
	return dir == "pam.d" || dir == "sshd_config.d" || dir == "ssh_config.d" || dir == "sudoers.d"
}

// safeValues are settings of a sensitive key that are not themselves
// secrets ("PasswordAuthentication no").
var safeValues = map[string]bool{
	"yes": true, "no": true, "true": true, "false": true, "on": true, "off": true,
	"enable": true, "enabled": true, "disable": true, "disabled": true,
	"none": true, "null": true, "nil": true, "required": true, "optional": true,
	"prohibit-password": true, "without-password": true, "forced-commands-only": true,
	// PAM control values: "password requisite pam_pwquality.so".
	"requisite": true, "sufficient": true, "include": true, "substack": true,
}

func plainlyNotSecret(v string) bool {
	v = strings.Trim(v, `"'`)
	switch {
	case v == "":
		return true
	case safeValues[strings.ToLower(v)]:
		return true
	case strings.HasPrefix(v, "/") && !strings.ContainsAny(v, " \t"):
		return true // a file holding the secret, not the secret
	case strings.HasPrefix(v, "$") && !strings.ContainsAny(v[1:], "$./"):
		return true // $VAR, ${VAR}: a reference, not a value (crypt hashes have more $)
	case strings.HasPrefix(v, "[") && strings.Contains(v, "="):
		return true // PAM "[success=1 default=ignore]"
	case strings.HasPrefix(v, "[REDACTED:"):
		return true
	}
	return false
}

// Redactor masks secrets, and hashes file content, with a secret key.
type Redactor struct{ key []byte }

// RedactionKeySize is the size of a Redactor's key.
const RedactionKeySize = 32

// NewRedactor returns a Redactor with a fresh random key: tags can't be
// compared across runs.
func NewRedactor() (*Redactor, error) {
	key := make([]byte, RedactionKeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return &Redactor{key: key}, nil
}

// NewRedactorWithKey uses a saved key (--state-dir), so tags and hashes in a
// saved baseline stay comparable after a restart.
func NewRedactorWithKey(key []byte) (*Redactor, error) {
	if len(key) != RedactionKeySize {
		return nil, fmt.Errorf("redaction key is %d bytes, want %d", len(key), RedactionKeySize)
	}
	return &Redactor{key: bytes.Clone(key)}, nil
}

// mac is HMAC-SHA256 over a domain label and data, so a tag can never equal
// a file hash.
func (r *Redactor) mac(domain string, data []byte) [sha256.Size]byte {
	m := hmac.New(sha256.New, r.key)
	m.Write([]byte(domain))
	m.Write([]byte{0})
	m.Write(data)
	var out [sha256.Size]byte
	copy(out[:], m.Sum(nil))
	return out
}

func (r *Redactor) tag(secret string) string {
	sum := r.mac("tag", []byte(secret))
	return "[REDACTED:" + hex.EncodeToString(sum[:3]) + "]"
}

// Sum is a keyed hash of file content: it tells whether a file changed,
// and unlike a plain SHA-256 it can't be used to guess a small secret file
// offline from a saved baseline.
func (r *Redactor) Sum(data []byte) [sha256.Size]byte { return r.mac("file", data) }

// Text masks the secrets in a whole file of path, line by line.
func (r *Redactor) Text(path string, data []byte) []byte {
	tokenOnly := noSecretFile(path)
	lines := bytes.SplitAfter(data, []byte("\n"))
	var out bytes.Buffer
	out.Grow(len(data))
	for _, l := range lines {
		body, nl := bytes.CutSuffix(l, []byte("\n"))
		masked, _ := r.line(string(body), tokenOnly)
		out.WriteString(masked)
		if nl {
			out.WriteByte('\n')
		}
	}
	return out.Bytes()
}

// Line masks the secrets in one line of text.
func (r *Redactor) Line(s string) (string, bool) { return r.line(s, false) }

func (r *Redactor) line(s string, tokenOnly bool) (string, bool) {
	if len(s) > maxRedactLine {
		return r.tag(s) + " (line too long to check)", true
	}
	redacted := false
	for _, rule := range redactRules {
		if tokenOnly && !rule.tokenOnly {
			continue
		}
		var red bool
		s, red = r.apply(rule, s)
		redacted = redacted || red
	}
	return s, redacted
}

// apply masks every match of rule in s. A value left alone is scanned
// again from its start, so "opts=password=x" still finds password=x.
func (r *Redactor) apply(rule redactRule, s string) (string, bool) {
	anchored := strings.HasPrefix(rule.re.String(), "^")
	var out strings.Builder
	last, pos, redacted := 0, 0, false
	for pos <= len(s) {
		if anchored && pos > 0 {
			break
		}
		loc := rule.re.FindStringSubmatchIndex(s[pos:])
		if loc == nil || loc[2*rule.value] < 0 {
			break
		}
		vs, ve := pos+loc[2*rule.value], pos+loc[2*rule.value+1]
		v := s[vs:ve]
		mask := v != "" && !strings.HasPrefix(v, "[REDACTED:")
		if mask && rule.key > 0 {
			key := s[pos+loc[2*rule.key] : pos+loc[2*rule.key+1]]
			mask = sensitiveKey(key) && !plainlyNotSecret(v)
		}
		next := vs
		if mask {
			out.WriteString(s[last:vs])
			out.WriteString(r.tag(strings.Trim(v, `"'`)))
			last, redacted, next = ve, true, ve
		}
		if next <= pos {
			next = max(ve, pos+1)
		}
		pos = next
	}
	if !redacted {
		return s, false
	}
	out.WriteString(s[last:])
	return out.String(), true
}

// Diff masks the secrets in every line of a unified diff of path, context
// lines included.
func (r *Redactor) Diff(path, diff string) (string, bool) {
	if diff == "" {
		return "", false
	}
	lines := strings.SplitAfter(diff, "\n")
	masked := false
	for i, l := range lines {
		if l == "" || strings.HasPrefix(l, "@@") || strings.HasPrefix(l, `\ `) {
			continue
		}
		body, nl := strings.TrimSuffix(l, "\n"), strings.HasSuffix(l, "\n")
		if body == "" {
			continue
		}
		out, red := r.line(body[1:], noSecretFile(path))
		if red {
			masked = true
			lines[i] = body[:1] + out
			if nl {
				lines[i] += "\n"
			}
		}
	}
	return strings.Join(lines, ""), masked
}
