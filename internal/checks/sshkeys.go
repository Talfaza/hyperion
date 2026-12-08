package checks

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// Host keys are judged from their public halves (<key>.pub): the private
// keys are secrets the scanner has no reason to read.

// minRSABits is the smallest RSA host key accepted (NIST SP 800-57: 3072
// bits for 128-bit security).
const minRSABits = 3072

// hostKey is what a .pub file says about one host key.
type hostKey struct {
	path string
	typ  string // key type from the key blob, e.g. "ecdsa-sha2-nistp384"
	bits int    // RSA modulus size; 0 for other types
}

var errBadPublicKey = errors.New("malformed public key")

// parsePublicKey reads an OpenSSH public key line ("type base64 comment").
// The type is taken from the encoded blob, which is what sshd uses, and must
// agree with the text label.
func parsePublicKey(line string) (typ string, bits int, err error) {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return "", 0, errBadPublicKey
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return "", 0, errBadPublicKey
	}
	str := func() ([]byte, bool) {
		if len(blob) < 4 {
			return nil, false
		}
		n := binary.BigEndian.Uint32(blob)
		if int64(n) > int64(len(blob))-4 { // widening only: no overflow
			return nil, false
		}
		v := blob[4 : 4+n]
		blob = blob[4+n:]
		return v, true
	}
	t, ok := str()
	if !ok || string(t) != fields[0] {
		return "", 0, errBadPublicKey
	}
	typ = string(t)
	if typ == "ssh-rsa" {
		if _, ok := str(); !ok { // public exponent
			return "", 0, errBadPublicKey
		}
		n, ok := str()
		if !ok {
			return "", 0, errBadPublicKey
		}
		bits = new(big.Int).SetBytes(n).BitLen()
	}
	return typ, bits, nil
}

// readHostKeys reads the public half of every host key sshd loads.
func readHostKeys(h hostReader, paths []string) ([]hostKey, error) {
	var keys []hostKey
	for _, p := range paths {
		data, err := h.ReadFile(p + ".pub")
		if err != nil {
			return nil, fmt.Errorf("host key %s: cannot read its public key: %w", p, err)
		}
		typ, bits, err := parsePublicKey(firstNonEmptyLine(string(data)))
		if err != nil {
			return nil, fmt.Errorf("host key %s.pub: %w", p, err)
		}
		keys = append(keys, hostKey{path: p, typ: typ, bits: bits})
	}
	return keys, nil
}

type hostReader interface {
	ReadFile(path string) ([]byte, error)
}

func firstNonEmptyLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			return l
		}
	}
	return ""
}

func (k hostKey) String() string {
	if k.bits > 0 {
		return fmt.Sprintf("%s (%s, %d bits)", k.path, k.typ, k.bits)
	}
	return fmt.Sprintf("%s (%s)", k.path, k.typ)
}

// weakHostKey says why a host key is weak, or "" when it is not.
func weakHostKey(k hostKey) string {
	switch {
	case k.typ == "ssh-dss":
		return "DSA, removed from OpenSSH"
	case k.typ == "ssh-rsa" && k.bits < minRSABits:
		return fmt.Sprintf("RSA under %d bits", minRSABits)
	}
	return ""
}

// strongHostKey reports whether a key follows OpenSSH's new defaults: ECDSA
// P-384 (the ssh-keygen default since OpenSSH 10.7, replacing Ed25519),
// P-521, or a post-quantum ML-DSA hybrid.
func strongHostKey(k hostKey) bool {
	return k.typ == "ecdsa-sha2-nistp384" || k.typ == "ecdsa-sha2-nistp521" || strings.HasPrefix(k.typ, "ssh-mldsa")
}

// hostKeyCheck runs eval on sshd's host keys.
func hostKeyCheck(c Check, eval func([]hostKey) Result) Check {
	return sshCheck(c, func(s *sshdSettings) Result {
		if s.noHostKeys || len(s.hostKeys) == 0 {
			return skip("sshd has no host keys yet; they are created when it first starts")
		}
		keys, err := readHostKeys(s.host, s.hostKeys)
		if err != nil {
			return errored(err)
		}
		return eval(keys)
	})
}

const sshHostKeyRestart = " Then `sshd -t` and restart sshd; clients will see a new host key fingerprint, so publish it (or use SSH certificates) before they connect."

func init() {
	register(
		hostKeyCheck(Check{
			ID: "SSH-015", Title: "SSH host keys are not weak (no DSA, RSA 3072+ bits)", Control: "A.8.24", Severity: High,
			Remediation: "Remove the weak key's `HostKey` line (or delete the default key file sshd loads) and keep an Ed25519 or ECDSA P-384 key; " +
				"for RSA, regenerate with `ssh-keygen -t rsa -b 4096 -f /etc/ssh/ssh_host_rsa_key -N ''`." + sshHostKeyRestart,
		}, func(keys []hostKey) Result {
			var weak []string
			for _, k := range keys {
				if why := weakHostKey(k); why != "" {
					weak = append(weak, k.String()+": "+why)
				}
			}
			if len(weak) > 0 {
				return fail("weak host keys: %s", joinLimited(weak, 3))
			}
			return pass("%d host keys, none weak", len(keys))
		}),

		hostKeyCheck(Check{
			ID: "SSH-016", Title: "SSH offers an ECDSA P-384 or post-quantum host key", Control: "A.8.24", Severity: Low,
			Remediation: "Generate a P-384 host key, OpenSSH's new default: `ssh-keygen -t ecdsa -b 384 -f /etc/ssh/ssh_host_ecdsa384_key -N ''`, " +
				"and add `HostKey /etc/ssh/ssh_host_ecdsa384_key` to " + sshDropIn + " (list it before the other HostKey lines)." + sshHostKeyRestart,
		}, func(keys []hostKey) Result {
			var types []string
			for _, k := range keys {
				if strongHostKey(k) {
					return pass("host key %s", k)
				}
				types = append(types, k.typ)
			}
			return fail("no ECDSA P-384/P-521 or ML-DSA host key (has %s); OpenSSH now defaults to P-384", joinLimited(types, 4))
		}),
	)
}
