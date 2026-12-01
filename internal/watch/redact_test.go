package watch

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func testRedactor(t testing.TB) *Redactor {
	t.Helper()
	r, err := NewRedactor()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

var tagRe = regexp.MustCompile(`\[REDACTED:[0-9a-f]{6}\]`)

// Each line holds the secret "hunter2xyz" (or a token) that must go.
var mustRedact = map[string]string{
	"key = value":         "password = hunter2xyz",
	"key=value":           "DB_PASSWORD=hunter2xyz",
	"export":              "export API_KEY=hunter2xyz",
	"yaml":                "  db_pass: hunter2xyz",
	"json":                `  "client_secret": "hunter2xyz",`,
	"quoted with space":   `secret = "hunter2 xyz"`,
	"ini token":           "auth_token=hunter2xyz",
	"sshd-like key value": "Passphrase hunter2xyz",
	"netrc":               "machine example.com login alice password hunter2xyz",
	"netrc line":          "  password hunter2xyz",
	"nested in a value":   "opts=password=hunter2xyz,ro",
	"suffix key":          "SMTP_PASS=hunter2xyz",
	"pwd key":             "db.pwd: hunter2xyz",
	"cli flag":            "/usr/bin/app --password=hunter2xyz --verbose",
	"cli flag spaced":     "mysql --password hunter2xyz -u root",
	"wpa psk":             `  psk="hunter2xyz"`,
	"url credentials":     "DATABASE_URL=postgres://alice:hunter2xyz@db:5432/app",
	"url in text":         "proxy http://bob:hunter2xyz@proxy.example.com:3128",
	"authorization":       "Authorization: Bearer hunter2xyzhunter2xyz",
	"bearer":              "curl -H 'X: bearer hunter2xyzhunter2xyz' https://x",
	"aws key id":          "aws_access_key_id = AKIAIOSFODNN7EXAMPLE",
	"aws key id bare":     "id AKIAIOSFODNN7EXAMPLE",
	"github token":        "GH=ghp_0123456789abcdefghijABCDEFGHIJ012345",
	"slack token":         "hook xoxb-1234567890-abcdefghij",
	"jwt":                 "cookie eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl",
	"crypt hash":          "root:$6$saltsalt$hashhashhashhashhash:19000::::::",
	"yescrypt":            "alice:$y$j9T$abcdefgh$ijklmnopqrstuvwxyz:19000::::::",
	"grub hash":           "password_pbkdf2 root grub.pbkdf2.sha512.10000.ABCDEF0123.456789",
}

var secrets = []string{"hunter2xyz", "hunter2 xyz", "AKIAIOSFODNN7EXAMPLE", "ghp_0123456789", "xoxb-1234567890",
	"eyJhbGciOiJIUzI1NiJ9", "hashhashhash", "ijklmnopqrst", "grub.pbkdf2.sha512"}

func TestRedactMasksSecrets(t *testing.T) {
	r := testRedactor(t)
	for name, line := range mustRedact {
		out, red := r.Line(line)
		if !red || !tagRe.MatchString(out) {
			t.Errorf("%s: %q → %q, want a redaction", name, line, out)
		}
		for _, s := range secrets {
			if strings.Contains(out, s) {
				t.Errorf("%s: %q still contains %q", name, out, s)
			}
		}
	}
}

// Configuration that looks sensitive but isn't must stay readable, or the
// diffs that matter (sshd hardening) become useless.
func TestRedactKeepsNonSecrets(t *testing.T) {
	r := testRedactor(t)
	for _, line := range []string{
		"PasswordAuthentication no",
		"PasswordAuthentication yes",
		"PermitEmptyPasswords no",
		"PermitRootLogin prohibit-password",
		"KbdInteractiveAuthentication no",
		"PubkeyAuthentication yes",
		"HostKey /etc/ssh/ssh_host_ed25519_key",
		"password_file = /run/secrets/db",
		"DB_PASSWORD=${DB_PASSWORD}",
		"token = $TOKEN",
		"auth required pam_unix.so try_first_pass",
		"password requisite pam_pwquality.so retry=3",
		"PASS_MAX_DAYS 90",
		"PASS_MIN_LEN\t8",
		"passim:x:973:",
		"bypass = true",
		"# Maximum number of attempts to change password if rejected (too easy)",
		"#   the password file is read at startup",
		"# Define the default password policy.",
		"	DESC 'Allow Machine Password changes (default: 0 => off)'",
		"Defaults timestamp_timeout=5",
		"127.0.0.1 localhost",
		"sed -i s/hello/world/ /etc/hyperion-watch-test",
		"https://example.com/path",
		"",
	} {
		if out, red := r.Line(line); red || out != line {
			t.Errorf("%q → %q: must not be redacted", line, out)
		}
	}
}

// A tag is stable within a run, so an unchanged secret looks unchanged and
// a changed one looks changed, without either being shown.
func TestRedactTagsAreStableAndKeyed(t *testing.T) {
	r := testRedactor(t)
	a, _ := r.Line("password = one")
	b, _ := r.Line("password: one")
	c, _ := r.Line("password = two")
	if tagRe.FindString(a) != tagRe.FindString(b) {
		t.Errorf("same secret, different tags: %q %q", a, b)
	}
	if tagRe.FindString(a) == tagRe.FindString(c) {
		t.Errorf("different secrets, same tag: %q %q", a, c)
	}
	other, _ := testRedactor(t).Line("password = one")
	if tagRe.FindString(a) == tagRe.FindString(other) {
		t.Error("tags must differ across runs (per-run key)")
	}
}

func TestRedactLongLineMaskedWhole(t *testing.T) {
	r := testRedactor(t)
	line := strings.Repeat("a", maxRedactLine) + " hunter2xyz"
	out, red := r.Line(line)
	if !red || strings.Contains(out, "hunter2xyz") || len(out) > 100 {
		t.Errorf("long line: %d bytes, redacted %v", len(out), red)
	}
}

func TestRedactDiff(t *testing.T) {
	r := testRedactor(t)
	diff := "@@ -1,3 +1,3 @@\n user = app\n-password = old-secret\n+password = new-secret\n\\ No newline at end of file\n"
	out, red := r.Diff("/etc/app.conf", diff)
	if !red || strings.Contains(out, "old-secret") || strings.Contains(out, "new-secret") {
		t.Fatalf("diff not redacted:\n%s", out)
	}
	lines := strings.Split(out, "\n")
	if lines[0] != "@@ -1,3 +1,3 @@" || lines[1] != " user = app" || !strings.HasPrefix(lines[2], "-password = [REDACTED:") ||
		!strings.HasPrefix(lines[3], "+password = [REDACTED:") || lines[4] != `\ No newline at end of file` {
		t.Errorf("diff structure changed:\n%s", out)
	}
	// Context lines are redacted too.
	if out, red := r.Diff("/etc/app.conf", "@@ -1,2 +1,2 @@\n token=abcdefgh\n-a\n+b\n"); !red || strings.Contains(out, "abcdefgh") {
		t.Errorf("context line not redacted:\n%s", out)
	}
	if out, red := r.Diff("/etc/app.conf", ""); out != "" || red {
		t.Error("empty diff")
	}
}

// FuzzRedact plants a secret after a sensitive key, inside arbitrary text:
// it must never come out.
func FuzzRedact(f *testing.F) {
	for _, line := range mustRedact {
		f.Add("x ", " y", line, uint32(1))
	}
	f.Add("", "", "", uint32(0))
	keys := []string{"password", "DB_PASSWORD", "api_key", "secret", "auth_token", "PASSPHRASE", "client-secret", "psk"}
	seps := []string{"=", " = ", ": ", ":", `": "`, "='", `="`}
	f.Fuzz(func(t *testing.T, prefix, suffix, noise string, n uint32) {
		clean := func(s string) string { return strings.NewReplacer("\n", " ", "\r", " ").Replace(s) }
		secret := fmt.Sprintf("Zq%08xSecret", n)
		line := clean(prefix) + keys[n%uint32(len(keys))] + seps[n/8%uint32(len(seps))] + secret + clean(suffix)
		out, _ := testRedactor(t).Line(line)
		if strings.Contains(out, secret) {
			t.Fatalf("secret survived:\n in: %q\nout: %q", line, out)
		}
		// Arbitrary input never panics, and never grows without bound.
		out, _ = testRedactor(t).Line(clean(noise))
		if len(out) > 2*len(noise)+64*(strings.Count(noise, " ")+1)+100 {
			t.Fatalf("output grew from %d to %d bytes", len(noise), len(out))
		}
	})
}

// Files that hold no secrets by design keep their settings readable; only
// token and hash formats are masked in them.
func TestRedactNoSecretFiles(t *testing.T) {
	r := testRedactor(t)
	for path, line := range map[string]string{
		"/etc/nsswitch.conf":             "passwd:     files systemd",
		"/etc/authselect/nsswitch.conf":  "shadow:     files",
		"/etc/pam.d/system-auth":         "password    sufficient    pam_unix.so yescrypt shadow use_authtok",
		"/etc/ssh/sshd_config.d/50.conf": "PasswordAuthentication yes",
	} {
		if out, red := r.Diff(path, "@@ -1 +1 @@\n+"+line+"\n"); red {
			t.Errorf("%s: %q redacted to %q", path, line, out)
		}
	}
	if out, red := r.Diff("/etc/passwd", "@@ -1 +1 @@\n+root:$6$saltsalt$hashhashhashhash:0:0::/root:/bin/sh\n"); !red || strings.Contains(out, "hashhash") {
		t.Errorf("a crypt hash in /etc/passwd must still be masked: %q", out)
	}
}
