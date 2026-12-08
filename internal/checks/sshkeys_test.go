package checks

import (
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
)

// Public keys generated with ssh-keygen (OpenSSH 9.9).
var testPubKeys = map[string]string{
	"ed25519":  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPpjol9i2jHZ4Ti85Sg9sRo64B6xtQFBAFrj2+VKwdkb",
	"ecdsa256": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBPurd62tekV4tPjBeFe3eXTwvda8N3Wa2xr9LwmbUICgUeGtDTxDpQ3bXWlyki/93WtqBRTgpZfHJpaw2lEElNk=",
	"ecdsa384": "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBDwZzUaQGHMPBW9sG8MxbX/FDNZ9FnIWxBc4uRZs0MsoEG2p24rTWBR6lglpTXgn+ng/Iym4r9B8rEveD+lEZYx/aOL4dV9xhvk2jmS3ANsqLh+fTq4+XC9JZdTH1zZ9oA==",
	"ecdsa521": "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBADdQ7Drtnx0Ecn7AHC7T7LT11kthnOjmVPsGTJzCiyw5V7gZiYddnTOMu/er7g0GIltT0iIv9l+a9gIOfAuqKvziwCcPyyl/dG/DaK4Q0pvGI5Yk8x1uHxNe3c0Em0IF6vNZwoURMSUcVqc4GuxCRrmGEHZfSBf7ZBuAM5jN/t6cqZV4A==",
	"rsa2048":  "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCgAI4e7MNNUEB3RZn3QoLsEkdELHS0ctmj8/aYGdr6uNgL795ATaUu6xbCmYH9il0oeCqJJpqY7JimVDoBwixxqZP8kLN3xfOjuYMN1uf8xicunj/Y2uQVNOG2Srht8681jnsb24N89dX0GUczT7e9Moy9nYRfW761uo1NIldy/nxpAtlbydaTuc9wUl+chg2iau1086CZHMFuTPppPdRUp6tMxjj6Q1TOytPLJJt+yc8HpPIgGmZAdwlW6uq7XU6vp97BnZ+4qiE2wFeJb0bhdhY7UtAXJ5XE+f0m+SwERDI4FDQe+/qM9KxxYp+Km4Oc9w1yHDEE0ZqwW/NwQSuV",
	"rsa3072":  "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDxaNChFURLQlxr6g4UxHz6WXR9Sqn5dXNsxoyJsw2ijWQIW+tAa6azyQxw8KJW84klzMdaV8CnKWfZ6OPqhR9R2BtEkUXTuLFRW16BCr9mI8KttppUAIIOjaCGfy7gYwpJyfBsGG8NQBGuieiGjY0Wzzl0Ge9EMnbqJyHdknN05ZZpcJFjEqHLlG3FFsaLgVQJNqTqESU6NMRnjLsdFyXFaMaFmarX+8OiCLT0oBY0Aq+aTNo9tpE1pwaujANCcD4b1wNygaRff1U29s+VObMVvyt93a0LeO1D9MY3hKUV+tozD8JVuW9Cu+kJMmPL1b1XApOEC7N0lfzYaCqZK6Zcl9OgXvXdJ5PvJr1fpFqvB7ITs486vs6ybJe545Qs/vjept8vB9+mX9jGyKNJfowKuoXo30W2+90bPPJlow+fM9V/sMq4CLPoos6W2tx1FUFJASF5kSOP4H0U06ip6c668TlYCWJLIdIVmEsGYoC1v6cnmGDGo3Q4eUjq1exeHxk=",
	"dsa":      sshBlob("ssh-dss", "p", "q", "g", "y"),
	"mldsa":    sshBlob("ssh-mldsa87-p384", "composite-public-key"),
}

// sshBlob builds a public key line for types ssh-keygen can't make here.
func sshBlob(typ string, fields ...string) string {
	var b []byte
	for _, f := range append([]string{typ}, fields...) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return typ + " " + base64.StdEncoding.EncodeToString(b)
}

func TestParsePublicKey(t *testing.T) {
	want := map[string]struct {
		typ  string
		bits int
	}{
		"ed25519":  {"ssh-ed25519", 0},
		"ecdsa256": {"ecdsa-sha2-nistp256", 0},
		"ecdsa384": {"ecdsa-sha2-nistp384", 0},
		"ecdsa521": {"ecdsa-sha2-nistp521", 0},
		"rsa2048":  {"ssh-rsa", 2048},
		"rsa3072":  {"ssh-rsa", 3072},
		"dsa":      {"ssh-dss", 0},
		"mldsa":    {"ssh-mldsa87-p384", 0},
	}
	for name, w := range want {
		typ, bits, err := parsePublicKey(testPubKeys[name] + " root@host")
		if err != nil || typ != w.typ || bits != w.bits {
			t.Errorf("%s: %s %d %v, want %s %d", name, typ, bits, err, w.typ, w.bits)
		}
	}
	// The label must agree with the blob: a relabeled key is not trusted.
	relabeled := "ecdsa-sha2-nistp384 " + strings.Fields(testPubKeys["ecdsa256"])[1]
	for _, bad := range []string{"", "ssh-ed25519", "ssh-ed25519 !!!notbase64", relabeled,
		"ssh-rsa " + base64.StdEncoding.EncodeToString([]byte{0, 0, 0, 7, 's', 's', 'h', '-', 'r', 's', 'a', 0, 0, 0, 9})} {
		if _, _, err := parsePublicKey(bad); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
}

func FuzzParsePublicKey(f *testing.F) {
	for _, k := range testPubKeys {
		f.Add(k)
	}
	f.Fuzz(func(t *testing.T, line string) {
		_, _, _ = parsePublicKey(line) // must never panic
	})
}

// hostKeyFixture sets up sshd -T listing the given keys (by testPubKeys name).
func hostKeyFixture(t *testing.T, names ...string) *fixture {
	f := newFixture(t)
	out := hardenedSSHDT
	for _, n := range names {
		p := "/etc/ssh/ssh_host_" + n + "_key"
		out += "hostkey " + p + "\n"
		f.file(p+".pub", testPubKeys[n]+" root@host\n")
	}
	return f.cmd("sshd -T", out, 0)
}

func TestHostKeyChecks(t *testing.T) {
	cases := []struct {
		keys           []string
		weak, p384     Status
		detailContains string
	}{
		// Today's distro default (sshd-keygen): passes 015, not yet the new default.
		{[]string{"rsa3072", "ecdsa256", "ed25519"}, Pass, Fail, "ssh-ed25519"},
		{[]string{"ecdsa384", "ed25519"}, Pass, Pass, "nistp384"},
		{[]string{"ecdsa521"}, Pass, Pass, "nistp521"},
		{[]string{"mldsa", "ed25519"}, Pass, Pass, "mldsa"},
		{[]string{"rsa2048", "ecdsa384"}, Fail, Pass, "2048 bits"},
		{[]string{"dsa", "ed25519"}, Fail, Fail, "DSA"},
	}
	for _, c := range cases {
		f := hostKeyFixture(t, c.keys...)
		weak, p384 := f.check("SSH-015"), f.check("SSH-016")
		if weak.Status != c.weak || p384.Status != c.p384 {
			t.Errorf("%v: SSH-015 %s (%s), SSH-016 %s (%s); want %s, %s", c.keys, weak.Status, weak.Detail, p384.Status, p384.Detail, c.weak, c.p384)
		}
		if !strings.Contains(weak.Detail+" "+p384.Detail, c.detailContains) {
			t.Errorf("%v: details %q / %q should mention %q", c.keys, weak.Detail, p384.Detail, c.detailContains)
		}
	}
}

func TestHostKeyChecksEdgeCases(t *testing.T) {
	// No hostkey lines (never-started sshd): nothing to judge.
	f := newFixture(t).cmd("sshd -T", hardenedSSHDT, 0)
	expect(t, "SSH-015", f.check("SSH-015"), Skip)
	// A host key whose .pub is missing can't be judged: an error, not a pass.
	f = newFixture(t).cmd("sshd -T", hardenedSSHDT+"hostkey /etc/ssh/ssh_host_x_key\n", 0)
	expect(t, "SSH-016", f.check("SSH-016"), Error)
	// File fallback (sshd -T unavailable): the default key files are found.
	f = newFixture(t).file("/etc/ssh/sshd_config", "PermitRootLogin no\n").
		file("/etc/ssh/ssh_host_ecdsa_key", "private").
		file("/etc/ssh/ssh_host_ecdsa_key.pub", testPubKeys["ecdsa384"]+"\n")
	expect(t, "SSH-016", f.check("SSH-016"), Pass)
}
