//go:build vmtest && libvirt

// Full-distro tests in libvirt VMs: real systemd, AppArmor/SELinux, firewall
// services and time sync, which Ksar microVMs cannot provide. Run with
// `make vm-test-libvirt`.
//
// Each test boots an official cloud image (downloaded once into
// HYPERION_VM_CACHE, default ~/.cache/hyperion-vm, and checked against the
// distro's SHA-256 list), scans it stock, hardens it with harden.sh and scans
// again. The VM is created with SMBIOS serial "hyperion-test-vm", which is the
// marker harden.sh's guard accepts.
//
// VMs run in the user's libvirt session (no root daemon, no storage pool) with
// passt networking: guest traffic leaves through ordinary host sockets, so host
// firewall rules for bridged guests (e.g. Docker's FORWARD DROP) don't apply,
// and SSH reaches the guest through a forwarded localhost port. The disk is a
// copy-on-write overlay on the cached image. The VM, its overlay and its
// console log are always deleted afterwards.
package vm

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	libvirtURI = "qemu:///session"
	vmSerial   = "hyperion-test-vm"
)

type cloudImage struct {
	name, family, osinfo string
	url, sumsURL         string
	sumLine              *regexp.Regexp // extracts the hex digest for the file
	// uefi boots with UEFI firmware. Rocky 9 cloud images do not boot with
	// the default legacy BIOS (nothing reaches the serial console).
	uefi bool
}

var cloudImages = []cloudImage{
	{
		name: "ubuntu", family: "debian", osinfo: "ubuntu24.04",
		url:     "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img",
		sumsURL: "https://cloud-images.ubuntu.com/noble/current/SHA256SUMS",
		sumLine: regexp.MustCompile(`(?m)^([0-9a-f]{64}) \*?noble-server-cloudimg-amd64\.img$`),
	},
	{
		name: "rocky", family: "rhel", osinfo: "rocky9",
		url:     "https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud-Base.latest.x86_64.qcow2",
		sumsURL: "https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud-Base.latest.x86_64.qcow2.CHECKSUM",
		sumLine: regexp.MustCompile(`(?m)^SHA256 \(Rocky-9-GenericCloud-Base\.latest\.x86_64\.qcow2\) = ([0-9a-f]{64})$`),
		uefi:    true,
	},
}

// libvirtTolerated are checks a hardened cloud VM may still not pass, with
// the reason. Everything else must pass. Only add entries backed by evidence.
var libvirtTolerated = map[string]string{
	// Cloud images are not LUKS-encrypted and a root disk cannot be encrypted
	// in place; real cloud servers use provider (KMS) encryption, recorded as
	// an exception. CRY-001 failing here is the correct verdict.
	"CRY-001": "cloud image root disks are not LUKS-encrypted (provider KMS encryption in production)",
}

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

func virsh(t *testing.T, args ...string) string {
	return run(t, "virsh", append([]string{"-c", libvirtURI}, args...)...)
}

// fetch downloads url into dir once and verifies it against the distro's
// published SHA-256 list.
func fetch(t *testing.T, dir string, img cloudImage) string {
	t.Helper()
	dst := filepath.Join(dir, filepath.Base(img.url))
	resp, err := http.Get(img.sumsURL)
	if err != nil {
		t.Fatal(err)
	}
	sums, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	m := img.sumLine.FindSubmatch(sums)
	if m == nil {
		t.Fatalf("%s: no SHA-256 for %s in %s", img.name, filepath.Base(img.url), img.sumsURL)
	}
	want := string(m[1])

	if digest(t, dst) != want {
		t.Logf("downloading %s", img.url)
		resp, err := http.Get(img.url)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		tmp := dst + ".part"
		f, err := os.Create(tmp)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(f, resp.Body); err != nil {
			f.Close()
			t.Fatal(err)
		}
		f.Close()
		if got := digest(t, tmp); got != want {
			os.Remove(tmp)
			t.Fatalf("%s: SHA-256 mismatch: got %s want %s", img.name, got, want)
		}
		if err := os.Rename(tmp, dst); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

func digest(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// freePort asks the kernel for an unused localhost TCP port.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

type testVM struct {
	t    *testing.T
	name string
	port int
	key  string
}

func (v *testVM) sshOpts() []string {
	return []string{"-i", v.key, "-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=5"}
}

// ssh runs cmd in the VM. On failure the error includes the command's stderr.
func (v *testVM) ssh(cmd string) (string, error) {
	args := append(v.sshOpts(), "-p", fmt.Sprint(v.port), "hyperion@127.0.0.1", cmd)
	c := exec.Command("ssh", args...)
	var stderr strings.Builder
	c.Stderr = &stderr
	out, err := c.Output()
	if err != nil {
		err = fmt.Errorf("%w\n%s", err, stderr.String())
	}
	return string(out), err
}

func (v *testVM) scp(src, dst string) {
	v.t.Helper()
	args := append(append([]string{"-q", "-P", fmt.Sprint(v.port)}, v.sshOpts()...), src, "hyperion@127.0.0.1:"+dst)
	run(v.t, "scp", args...)
}

// boot creates the VM and registers its removal (VM, overlay, console log).
func boot(t *testing.T, img cloudImage, base, cache string) *testVM {
	t.Helper()
	name := "hyperion-test-" + img.name
	work := filepath.Join(cache, "run-"+img.name)
	undefine := func() {
		exec.Command("virsh", "-c", libvirtURI, "destroy", name).Run()
		exec.Command("virsh", "-c", libvirtURI, "undefine", name, "--nvram").Run()
		os.RemoveAll(work)
	}
	undefine() // leftovers from an interrupted run
	t.Cleanup(undefine)
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}

	key := filepath.Join(work, "id_ed25519")
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", vmSerial, "-f", key)
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	userData := fmt.Sprintf(`#cloud-config
users:
  - name: hyperion
    groups: [wheel]
    shell: /bin/bash
    sudo: ["ALL=(ALL) NOPASSWD:ALL"]
    lock_passwd: true
    ssh_authorized_keys:
      - %s
ssh_pwauth: false
`, strings.TrimSpace(string(pub)))
	seedDir := filepath.Join(work, "seed")
	os.MkdirAll(seedDir, 0o755)
	os.WriteFile(filepath.Join(seedDir, "user-data"), []byte(userData), 0o644)
	os.WriteFile(filepath.Join(seedDir, "meta-data"), []byte("instance-id: "+name+"\nlocal-hostname: "+name+"\n"), 0o644)
	seedISO := filepath.Join(work, "seed.iso")
	run(t, "genisoimage", "-quiet", "-output", seedISO, "-volid", "cidata", "-joliet", "-rock",
		filepath.Join(seedDir, "user-data"), filepath.Join(seedDir, "meta-data"))

	disk := filepath.Join(work, "disk.qcow2")
	run(t, "qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", base, disk, "20G")
	console := filepath.Join(work, "console.log")

	v := &testVM{t: t, name: name, key: key, port: freePort(t)}
	var firmware []string
	if img.uefi {
		firmware = []string{"--boot", "uefi"}
	}
	run(t, "virt-install", append(firmware, "--connect", libvirtURI, "--import", "--name", name,
		"--memory", "2048", "--vcpus", "2",
		// Rocky/RHEL 9 need x86-64-v2; a generic CPU model will not boot them.
		"--cpu", "host-passthrough",
		"--disk", "path="+disk+",bus=virtio",
		"--disk", "path="+seedISO+",device=cdrom",
		"--network", fmt.Sprintf("type=user,backend.type=passt,model=virtio,"+
			"portForward0.proto=tcp,portForward0.range0.start=%d,portForward0.range0.to=22", v.port),
		"--serial", "file,path="+console,
		"--osinfo", "name="+img.osinfo+",require=off",
		"--sysinfo", "system.serial="+vmSerial,
		"--graphics", "none", "--noautoconsole")...)

	deadline := time.Now().Add(6 * time.Minute)
	for {
		if _, err := v.ssh("cloud-init status --wait >/dev/null 2>&1; true"); err == nil {
			return v
		}
		if time.Now().After(deadline) {
			log, _ := os.ReadFile(console)
			lines := strings.Split(string(log), "\n")
			t.Fatalf("SSH never came up; last console lines:\n%s", strings.Join(lines[max(0, len(lines)-40):], "\n"))
		}
		time.Sleep(3 * time.Second)
	}
}

// scan runs cmd (which must print one JSON report) and parses it.
func (v *testVM) scan(t *testing.T, cmd string) report {
	t.Helper()
	out, err := v.ssh(cmd)
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, out)
	}
	return parse(t, []byte(out))
}

// waitTimeSync gives NTP time to converge on a freshly booted VM and logs
// the NTP client's own view if it does not.
func (v *testVM) waitTimeSync(t *testing.T) {
	for i := 0; i < 60; i++ {
		out, _ := v.ssh("timedatectl show -p NTPSynchronized --value")
		if strings.TrimSpace(out) == "yes" {
			return
		}
		time.Sleep(3 * time.Second)
	}
	out, _ := v.ssh("timedatectl status; timedatectl timesync-status 2>&1; chronyc tracking 2>&1; chronyc sources 2>&1; true")
	t.Logf("clock not synchronized after 3 min:\n%s", out)
}

func logNonPass(t *testing.T, label string, r report) {
	t.Helper()
	for _, f := range r.Findings {
		if f.Status != "pass" {
			t.Logf("%s %-5s %-8s %s", label, f.Status, f.ID, f.Detail)
		}
	}
	t.Logf("%s score %d", label, r.Score)
}

func TestLibvirt(t *testing.T) {
	for _, tool := range []string{"virsh", "virt-install", "qemu-img", "genisoimage", "ssh", "scp", "ssh-keygen"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	if _, err := exec.LookPath("passt"); err != nil {
		t.Skip("passt not installed")
	}
	h := setup(t)
	home, _ := os.UserHomeDir()
	cache := env("HYPERION_VM_CACHE", filepath.Join(home, ".cache/hyperion-vm"))
	if err := os.MkdirAll(cache, 0o755); err != nil {
		t.Fatal(err)
	}

	for _, img := range cloudImages {
		t.Run(img.name, func(t *testing.T) {
			base := fetch(t, cache, img)
			v := boot(t, img, base, cache)
			v.scp(h.bin, "/home/hyperion/hyperion-trace")
			v.scp(h.harden, "/home/hyperion/harden.sh")
			v.waitTimeSync(t)

			stock := v.scan(t, "sudo /home/hyperion/hyperion-trace scan --format json")
			sanity(t, stock)
			logNonPass(t, "stock", stock)
			if stock.Host.Family != img.family {
				t.Errorf("family %q, want %q", stock.Host.Family, img.family)
			}
			got := stock.byID()
			// The paths Ksar cannot exercise must produce real answers here.
			if got["MAC-001"].Status != "pass" {
				t.Errorf("MAC-001 on a stock %s: %s (%s), want pass (AppArmor/SELinux enforcing)", img.name, got["MAC-001"].Status, got["MAC-001"].Detail)
			}
			for _, id := range []string{"NET-002", "TIME-001", "SSH-001"} {
				if s := got[id].Status; s == "skip" || s == "error" {
					t.Errorf("%s: %s (%s), want a real verdict under systemd", id, s, got[id].Detail)
				}
			}

			// Every profile on the stock VM, with real systemd, SELinux or
			// AppArmor and running services.
			out, err := v.ssh("sudo sh -c " + shellQuote(profileScript("/home/hyperion/hyperion-trace")))
			if err != nil {
				t.Fatalf("profile scans: %v", err)
			}
			checkProfileInvariants(t, img.name+" stock", splitReports(t, out))

			// One root shell: harden, drop cloud-init's NOPASSWD rule (needed
			// only to get this shell), then scan.
			hard := v.scan(t, "sudo sh -c 'sh /home/hyperion/harden.sh && rm -f /etc/sudoers.d/90-cloud-init-users && /home/hyperion/hyperion-trace scan --format json'")
			sanity(t, hard)
			logNonPass(t, "hardened", hard)
			for _, f := range hard.Findings {
				if f.Status == "pass" {
					continue
				}
				if why, ok := libvirtTolerated[f.ID]; ok {
					t.Logf("tolerated %s: %s", f.ID, why)
					continue
				}
				t.Errorf("hardened %s: %s (%s), want pass", f.ID, f.Status, f.Detail)
			}
		})
	}
}

// shellQuote wraps s in single quotes for a remote shell.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// TestLibvirtWatch checks the experimental eBPF watcher on real kernels:
// every operation under the watched paths is reported with the right path,
// process and login user (including /boot, a separate mount on Rocky), and
// nothing outside them is.
func TestLibvirtWatch(t *testing.T) {
	for _, tool := range []string{"virsh", "virt-install", "qemu-img", "genisoimage", "ssh", "scp", "ssh-keygen", "passt"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	h := setup(t)
	home, _ := os.UserHomeDir()
	cache := env("HYPERION_VM_CACHE", filepath.Join(home, ".cache/hyperion-vm"))
	for _, img := range cloudImages {
		t.Run(img.name, func(t *testing.T) {
			base := fetch(t, cache, img)
			v := boot(t, img, base, cache)
			v.scp(h.bin, "/home/hyperion/hyperion-trace")
			uidOut, err := v.ssh("id -u")
			if err != nil {
				t.Fatal(err)
			}
			loginUID := strings.TrimSpace(uidOut)
			kernel, _ := v.ssh("uname -r; findmnt -n -o SOURCE /boot || echo 'same fs as /'")

			// The flood runs last: every rm is one rate-limit actor, so the
			// flood's cleanup would otherwise use up the budget of the
			// deletes checked below. (No quotes in the script: it is inside
			// sh -c '…'.)
			// Two watchers see the same activity: one raw (--no-merge), one
			// merging the events of each change. The section markers are
			// built at run time: the script's text is in events' cmdline.
			out, err := v.ssh(`sudo sh -c '
F=/etc/hyperion-watch-test
/home/hyperion/hyperion-trace watch --format json --duration 120s > /tmp/watch.json 2> /tmp/watch.err &
W=$!
/home/hyperion/hyperion-trace watch --no-merge --format json --duration 120s > /tmp/raw.json 2> /tmp/raw.err &
R=$!
i=0; until grep -q "^ready" /tmp/watch.err && grep -q "^ready" /tmp/raw.err; do i=$((i+1)); [ $i -gt 300 ] && break; sleep 0.1; done
s() { sleep 0.4; }
echo hello >> $F
echo again >> $F; s
sed -i s/hello/world/ $F; s
echo staged > /tmp/hyperion-staged && mv /tmp/hyperion-staged /etc/hyperion-moved; s
chmod 600 $F; s
chown nobody $F; s
truncate -s 0 $F; s
mkdir -p /etc/hyperion-sub/deep && echo x > /etc/hyperion-sub/deep/file; s
touch /boot/hyperion-boot-test; s
cat /etc/hostname > /dev/null
echo ignored > /tmp/hyperion-not-watched
printf "user = app\ndb_password = hunter2xyz\n" > /etc/hyperion-app.conf; s
printf "user = app\ndb_password = rotated9abc\n" > /etc/hyperion-app.conf; s
useradd -M -s /sbin/nologin hyperionx; s
userdel hyperionx; s
sh -c "echo one > /etc/hyperion-race"; sh -c "echo two >> /etc/hyperion-race"; s
echo "* * * * * root true" > /var/tmp/hyperion-payload && ln /var/tmp/hyperion-payload /etc/hyperion-linked; s
rm $F /etc/hyperion-moved /boot/hyperion-boot-test /etc/hyperion-race /etc/hyperion-linked /var/tmp/hyperion-payload /etc/hyperion-app.conf
rm -r /etc/hyperion-sub
sleep 10
mkdir -p /etc/hyperion-flood
for i in $(seq 1 200); do echo x > /etc/hyperion-flood/f$i; [ $i = 100 ] && echo "# flood test" > /etc/sudoers.d/hyperion-flood-test; done; s
rm -r /etc/hyperion-flood /etc/sudoers.d/hyperion-flood-test
sleep 1; kill -INT $W $R; wait $W $R
cat /tmp/raw.json; echo "=== $(echo merged)"; cat /tmp/watch.json; echo "=== $(echo stderr)"; cat /tmp/raw.err /tmp/watch.err'`)
			if err != nil {
				t.Fatalf("watch run: %v\n%s", err, out)
			}
			// The secrets are in the script, so in every sh event's command
			// line, and in the file: neither may come out anywhere.
			for _, secret := range []string{"hunter2xyz", "rotated9abc"} {
				if strings.Contains(out, secret) {
					t.Errorf("secret %q leaked into watch output", secret)
				}
			}
			rawOut, rest, ok1 := strings.Cut(out, "\n=== merged\n")
			mergedOut, errOut, ok2 := strings.Cut(rest, "\n=== stderr\n")
			if !ok1 || !ok2 {
				t.Fatalf("unexpected output:\n%s", out)
			}
			if errOut = strings.TrimSpace(errOut); errOut != "" {
				t.Logf("watch stderr: %s", errOut)
			}
			type ev struct {
				Op, Path, From, Comm string
				UID, EUID            uint32
				LoginUID             *uint32 `json:"login_uid"`
				Mode                 *uint32
				NewOwner             *uint32 `json:"new_uid"`
				Ops                  []string
				Diff                 string
				DiffNote             string `json:"diff_note"`
				Redacted             bool
				Suppressed           int
			}
			parse := func(text string) []ev {
				var events []ev
				for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
					var e ev
					if line != "" && json.Unmarshal([]byte(line), &e) == nil {
						events = append(events, e)
					}
				}
				return events
			}
			raw, merged := parse(rawOut), parse(mergedOut)
			t.Logf("%s (kernel %s): %d raw events, %d merged changes", img.name, strings.ReplaceAll(strings.TrimSpace(kernel), "\n", ", /boot on "), len(raw), len(merged))
			for _, e := range merged {
				t.Logf("  %-8s %-40s from=%-24q comm=%-8s euid=%d login=%v ops=%v diff=%q note=%q", e.Op, e.Path, e.From, e.Comm, e.EUID, deref(e.LoginUID), e.Ops, e.Diff, e.DiffNote)
			}

			for _, e := range raw {
				if strings.Contains(e.Path, "shadow") || strings.Contains(e.From, "shadow") {
					t.Logf("  raw: %-8s %-24s from=%q comm=%s", e.Op, e.Path, e.From, e.Comm)
				}
			}
			const f = "/etc/hyperion-watch-test"
			has := func(events []ev, pred func(ev) bool) bool {
				for _, e := range events {
					if pred(e) {
						return true
					}
				}
				return false
			}
			check := func(name string, events []ev, want map[string]func(ev) bool) {
				for what, pred := range want {
					if !has(events, pred) {
						t.Errorf("%s: missing: %s", name, what)
					}
				}
				for _, e := range events {
					if e.Op != "suppressed" && !strings.HasPrefix(e.Path, "/etc/") && !strings.HasPrefix(e.Path, "/boot/") {
						t.Errorf("%s: event outside watched paths: %s %s", name, e.Op, e.Path)
					}
					if e.Path == "/etc/hostname" {
						t.Errorf("%s: a read of /etc/hostname was reported", name)
					}
					if e.Comm == "sh" && e.Path == f && (e.EUID != 0 || e.LoginUID == nil || fmt.Sprint(*e.LoginUID) != loginUID) {
						t.Errorf("%s: attributed to euid %d login %v, want euid 0 login %s", name, e.EUID, deref(e.LoginUID), loginUID)
					}
				}
			}
			common := map[string]func(ev) bool{
				"mv from /tmp":  func(e ev) bool { return e.Op == "rename" && e.Path == "/etc/hyperion-moved" && e.From == "" },
				"chmod 600":     func(e ev) bool { return e.Op == "chmod" && e.Path == f && e.Mode != nil && *e.Mode == 0o600 },
				"chown nobody":  func(e ev) bool { return e.Op == "chown" && e.Path == f && e.NewOwner != nil && *e.NewOwner == 65534 },
				"nested create": func(e ev) bool { return e.Op == "create" && e.Path == "/etc/hyperion-sub/deep/file" },
				"/boot create":  func(e ev) bool { return e.Op == "create" && e.Path == "/boot/hyperion-boot-test" },
				// ln from outside the watched tree installs a file without
				// opening or renaming anything.
				"hard link in": func(e ev) bool { return e.Op == "link" && e.Path == "/etc/hyperion-linked" && e.From == "" },
				"delete":       func(e ev) bool { return e.Op == "delete" && e.Path == f },
			}
			rawWant := map[string]func(ev) bool{
				"create by echo":           func(e ev) bool { return e.Op == "create" && e.Path == f && e.Comm == "sh" },
				"write by echo":            func(e ev) bool { return e.Op == "write" && e.Path == f && e.Comm == "sh" },
				"sed -i renames onto file": func(e ev) bool { return e.Op == "rename" && e.Path == f && strings.HasPrefix(e.From, "/etc/sed") },
				"truncate":                 func(e ev) bool { return e.Op == "truncate" && e.Path == f },
			}
			mergedWant := map[string]func(ev) bool{
				// Both appends come from the same shell: one change.
				"echo create + write": func(e ev) bool {
					return e.Op == "create" && e.Path == f && e.Comm == "sh" && slices.Equal(e.Ops, []string{"create", "write"})
				},
				// truncate(1) opens for writing, then truncates: the same pair as
				// a shell's "> file", so the change is a write.
				"truncate as write": func(e ev) bool {
					return e.Op == "write" && e.Path == f && e.Comm == "truncate" && slices.Contains(e.Ops, "truncate")
				},
				// sed's temp file, write and rename: one write, temp name gone,
				// diffed against the content the shell wrote.
				"sed -i as one write with its diff": func(e ev) bool {
					return e.Op == "write" && e.Path == f && e.Comm == "sed" && e.From == "" &&
						slices.Contains(e.Ops, "create") && slices.Contains(e.Ops, "rename") &&
						e.Diff == "@@ -1,2 +1,2 @@\n-hello\n+world\n again\n"
				},
				"new file diffed against nothing": func(e ev) bool {
					return e.Op == "create" && e.Path == f && e.Diff == "@@ -0,0 +1,2 @@\n+hello\n+again\n"
				},
				"mv from /tmp diffed as new": func(e ev) bool {
					return e.Op == "rename" && e.Path == "/etc/hyperion-moved" && e.Diff == "@@ -0,0 +1 @@\n+staged\n"
				},
				"delete shows the last content": func(e ev) bool {
					return e.Op == "delete" && e.Path == "/etc/hyperion-moved" && e.Diff == "@@ -1 +0,0 @@\n-staged\n"
				},
				"truncate diff": func(e ev) bool {
					return e.Comm == "truncate" && e.Path == f && e.Diff == "@@ -1,2 +0,0 @@\n-world\n-again\n"
				},
				// Two processes within the merge window: flagged, not blamed.
				"race flagged": func(e ev) bool {
					return e.Path == "/etc/hyperion-race" && e.DiffNote == "another process changed the file at the same time: this diff may include its change"
				},
				"hard link diffed as new": func(e ev) bool {
					return e.Op == "link" && e.Path == "/etc/hyperion-linked" && e.Diff == "@@ -0,0 +1 @@\n+* * * * * root true\n"
				},
				// A password changed: the diff shows it changed, never what it is.
				"rotated password redacted": func(e ev) bool {
					return e.Path == "/etc/hyperion-app.conf" && e.Redacted &&
						regexp.MustCompile(`^@@ -1,2 \+1,2 @@\n user = app\n-db_password = \[REDACTED:([0-9a-f]{6})\]\n\+db_password = \[REDACTED:([0-9a-f]{6})\]\n$`).MatchString(e.Diff)
				},
				// One shell writing 200 files: summarized past its budget...
				"flood summarized": func(e ev) bool {
					return e.Op == "suppressed" && e.Path == "/etc/hyperion-flood" && e.Comm == "sh" && e.Suppressed >= 100
				},
				// ...but its edit to a critical file in the middle still shows.
				"critical edit during the flood shown": func(e ev) bool {
					return e.Op == "create" && e.Path == "/etc/sudoers.d/hyperion-flood-test" && e.Comm == "sh"
				},
				// useradd rewrites /etc/shadow: reported, never shown.
				"shadow change hidden": func(e ev) bool {
					return e.Path == "/etc/shadow" && e.Diff == "" && e.DiffNote == "content changed (sensitive file, not shown)"
				},
			}
			maps.Copy(rawWant, common)
			maps.Copy(mergedWant, common)
			check("raw", raw, rawWant)
			check("merged", merged, mergedWant)
			for _, e := range merged {
				if strings.HasPrefix(e.Path, "/etc/sed") {
					t.Errorf("merged: sed's temp file reported on its own: %s %s", e.Op, e.Path)
				}
				// Crypt hashes ($y$ yescrypt, $6$ sha512, …) after a field
				// separator: none may leak through a diff. /etc/passwd and
				// /etc/group diffs are fine, they hold no secrets.
				if passwordHash.MatchString(e.Diff) {
					t.Errorf("merged: password hash in a diff of %s", e.Path)
				}
			}
			for _, e := range raw {
				if e.Diff != "" || e.DiffNote != "" {
					t.Errorf("raw: --no-merge must not diff (%s %s)", e.Op, e.Path)
				}
			}
			shownFlood := 0
			for _, e := range merged {
				if strings.HasPrefix(e.Path, "/etc/hyperion-flood/") && e.Comm == "sh" {
					shownFlood++
				}
			}
			if shownFlood > 50 {
				t.Errorf("merged: %d flood changes shown, want at most the rate limit (50)", shownFlood)
			}
			if len(raw) > 0 && len(merged) >= len(raw) {
				t.Errorf("merging did not reduce %d raw events (got %d)", len(raw), len(merged))
			}
		})
	}
}

var passwordHash = regexp.MustCompile(`:\$[0-9a-z]+\$`)

// TestLibvirtWatchState checks --state-dir end to end: changes made while
// watch is stopped are reported when it starts again, and nothing secret is
// ever written to the state directory.
func TestLibvirtWatchState(t *testing.T) {
	for _, tool := range []string{"virsh", "virt-install", "qemu-img", "genisoimage", "ssh", "scp", "ssh-keygen", "passt"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	h := setup(t)
	home, _ := os.UserHomeDir()
	cache := env("HYPERION_VM_CACHE", filepath.Join(home, ".cache/hyperion-vm"))
	for _, img := range cloudImages {
		t.Run(img.name, func(t *testing.T) {
			base := fetch(t, cache, img)
			v := boot(t, img, base, cache)
			v.scp(h.bin, "/home/hyperion/hyperion-trace")
			// No quotes inside: the script is in sh -c '…'.
			out, err := v.ssh(`sudo sh -c '
D=/var/lib/hyperion/watch
run() {
  /home/hyperion/hyperion-trace watch --state-dir $D --format json --duration 120s > /tmp/$1.json 2> /tmp/$1.err &
  P=$!
  i=0; until grep -q "^ready" /tmp/$1.err; do i=$((i+1)); [ $i -gt 300 ] && break; sleep 0.1; done
  sleep 1; kill -INT $P; wait $P
}
printf "user = app\ndb_password = before1secret\n" > /etc/hyperion-state.conf
echo x > /etc/hyperion-state-gone
MODE=$(stat -c %a /etc/shadow)
run first
printf "user = app\ndb_password = after2secret\n" > /etc/hyperion-state.conf
rm /etc/hyperion-state-gone
echo hello > /etc/hyperion-state-new
chmod 644 /etc/shadow
run second
chmod $MODE /etc/shadow
rm -f /etc/hyperion-state.conf /etc/hyperion-state-new
echo "=== $(echo first)"; cat /tmp/first.json
echo "=== $(echo second)"; cat /tmp/second.json
echo "=== $(echo stderr)"; cat /tmp/first.err /tmp/second.err
echo "=== $(echo perms)"; stat -c "%a %U %n" $D $D/*
echo "=== $(echo leak)"; grep -rl -e before1secret -e after2secret $D || echo none'`)
			if err != nil {
				t.Fatalf("watch run: %v\n%s", err, out)
			}
			sections := map[string]string{}
			for _, part := range strings.Split(out, "\n=== ")[1:] {
				name, body, _ := strings.Cut(part, "\n")
				sections[name] = strings.TrimSpace(body)
			}
			t.Logf("stderr:\n%s\nperms:\n%s", sections["stderr"], sections["perms"])
			type ev struct {
				Op, Path, Diff, Comm string
				Offline              bool
				Mode                 *uint32
			}
			parse := func(text string) []ev {
				var events []ev
				for _, line := range strings.Split(text, "\n") {
					var e ev
					if line != "" && json.Unmarshal([]byte(line), &e) == nil {
						events = append(events, e)
					}
				}
				return events
			}
			for _, e := range parse(sections["first"]) {
				if e.Offline {
					t.Errorf("first run (no saved state) reported an offline change: %s %s", e.Op, e.Path)
				}
			}
			offline := map[string]ev{}
			for _, e := range parse(sections["second"]) {
				if e.Offline {
					offline[e.Path] = e
					t.Logf("  offline %-6s %-30s %q", e.Op, e.Path, e.Diff)
				}
			}
			tagLine := regexp.MustCompile(`^@@ -1,2 \+1,2 @@\n user = app\n-db_password = \[REDACTED:([0-9a-f]{6})\]\n\+db_password = \[REDACTED:([0-9a-f]{6})\]\n$`)
			if e := offline["/etc/hyperion-state.conf"]; e.Op != "write" || !tagLine.MatchString(e.Diff) {
				t.Errorf("rotated password: %s %q", e.Op, e.Diff)
			} else if m := tagLine.FindStringSubmatch(e.Diff); m[1] == m[2] {
				t.Error("the two passwords got the same tag")
			}
			if e := offline["/etc/hyperion-state-gone"]; e.Op != "delete" || e.Diff != "@@ -1 +0,0 @@\n-x\n" {
				t.Errorf("deleted file: %s %q", e.Op, e.Diff)
			}
			if e := offline["/etc/hyperion-state-new"]; e.Op != "create" || e.Diff != "@@ -0,0 +1 @@\n+hello\n" {
				t.Errorf("created file: %s %q", e.Op, e.Diff)
			}
			if e := offline["/etc/shadow"]; e.Op != "chmod" || e.Mode == nil || *e.Mode != 0o644 || e.Diff != "" {
				t.Errorf("/etc/shadow chmod: %s mode %v", e.Op, e.Mode)
			}
			if sections["leak"] != "none" {
				t.Errorf("a password was written to the state directory: %s", sections["leak"])
			}
			for _, line := range strings.Split(sections["perms"], "\n") {
				f := strings.Fields(line)
				if len(f) != 3 || f[1] != "root" || (f[2] == "/var/lib/hyperion/watch" && f[0] != "700") || (f[2] != "/var/lib/hyperion/watch" && f[0] != "600") {
					t.Errorf("state permissions: %q", line)
				}
			}
			if strings.Contains(out, "before1secret") || strings.Contains(sections["second"], "after2secret") {
				t.Error("a password leaked into watch output")
			}
		})
	}
}

// TestLibvirtWatchService installs watch the way the packages do (binary,
// unit, maintainer scripts) and runs it as hyperion-watch.service: installed
// disabled, events in the journal, offline changes across a restart, the
// state directory private, and removal stops it.
func TestLibvirtWatchService(t *testing.T) {
	for _, tool := range []string{"virsh", "virt-install", "qemu-img", "genisoimage", "ssh", "scp", "ssh-keygen", "passt"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	h := setup(t)
	pkg, err := filepath.Abs("../../packaging")
	if err != nil {
		t.Fatal(err)
	}
	home, _ := os.UserHomeDir()
	cache := env("HYPERION_VM_CACHE", filepath.Join(home, ".cache/hyperion-vm"))
	for _, img := range cloudImages {
		t.Run(img.name, func(t *testing.T) {
			base := fetch(t, cache, img)
			v := boot(t, img, base, cache)
			v.scp(h.bin, "/home/hyperion/hyperion-trace")
			v.scp(filepath.Join(pkg, "systemd/hyperion-watch.service"), "/home/hyperion/hyperion-watch.service")
			for _, s := range []string{"postinstall", "preremove", "postremove"} {
				v.scp(filepath.Join(pkg, "scripts", s+".sh"), "/home/hyperion/"+s+".sh")
			}
			// No quotes inside: the script is in sh -c '…'.
			out, err := v.ssh(`sudo sh -c '
ready() { i=0; until journalctl -u hyperion-watch -o cat --since "$1" | grep -q "^ready"; do i=$((i+1)); [ $i -gt 300 ] && break; sleep 0.1; done; }
install -m 755 /home/hyperion/hyperion-trace /usr/bin/hyperion-trace
install -m 644 /home/hyperion/hyperion-watch.service /usr/lib/systemd/system/hyperion-watch.service
sh /home/hyperion/postinstall.sh configure
echo "=== $(echo installed)"; systemctl is-enabled hyperion-watch; systemctl is-active hyperion-watch
T1=$(date "+%Y-%m-%d %H:%M:%S")
systemctl enable --now hyperion-watch >/dev/null 2>&1
ready "$T1"
printf "user = app\ndb_password = svc1secret\n" > /etc/hyperion-svc.conf
sleep 2
systemctl stop hyperion-watch
echo offline >> /etc/hyperion-svc.conf
T2=$(date "+%Y-%m-%d %H:%M:%S")
systemctl start hyperion-watch
ready "$T2"
sleep 1
echo "=== $(echo journal)"; journalctl -u hyperion-watch -o cat --since "$T1"
echo "=== $(echo state)"; stat -c "%a %U %n" /var/lib/hyperion/watch
echo "=== $(echo security)"; systemd-analyze security hyperion-watch --no-pager 2>&1 | tail -1
sh /home/hyperion/preremove.sh remove
sh /home/hyperion/postremove.sh remove
echo "=== $(echo removed)"; systemctl is-enabled hyperion-watch; systemctl is-active hyperion-watch
rm -f /etc/hyperion-svc.conf'`)
			if err != nil {
				t.Fatalf("service run: %v\n%s", err, out)
			}
			sections := map[string]string{}
			for _, part := range strings.Split("\n"+out, "\n=== ")[1:] {
				name, body, _ := strings.Cut(part, "\n")
				sections[name] = strings.TrimSpace(body)
			}
			t.Logf("journal:\n%s", sections["journal"])
			t.Logf("systemd-analyze security: %s", sections["security"])
			if got := strings.Fields(sections["installed"]); len(got) != 2 || got[0] != "disabled" || got[1] != "inactive" {
				t.Errorf("after install: %q, want disabled and inactive", sections["installed"])
			}
			if got := strings.Fields(sections["removed"]); len(got) != 2 || got[0] != "disabled" || got[1] != "inactive" {
				t.Errorf("after removal: %q, want disabled and inactive", sections["removed"])
			}
			if sections["state"] != "700 root /var/lib/hyperion/watch" {
				t.Errorf("state directory: %q", sections["state"])
			}
			type ev struct {
				Op, Path, Diff, Comm string
				Offline              bool
			}
			var live, offline bool
			for _, line := range strings.Split(sections["journal"], "\n") {
				var e ev
				if json.Unmarshal([]byte(line), &e) != nil || e.Path != "/etc/hyperion-svc.conf" {
					continue
				}
				switch {
				case !e.Offline && e.Op == "create" && strings.Contains(e.Diff, "+db_password = [REDACTED:"):
					live = true
				case e.Offline && e.Op == "write" && strings.HasSuffix(e.Diff, "+offline\n"):
					offline = true
				}
			}
			if !live {
				t.Error("the live change was not in the journal")
			}
			if !offline {
				t.Error("the change made while the service was stopped was not reported")
			}
			if strings.Contains(out, "svc1secret") {
				t.Error("a password reached the journal")
			}
			for _, bad := range []string{"panic", "permission denied", "operation not permitted", "load eBPF"} {
				if strings.Contains(strings.ToLower(sections["journal"]), strings.ToLower(bad)) {
					t.Errorf("journal mentions %q", bad)
				}
			}
		})
	}
}

func deref(p *uint32) any {
	if p == nil {
		return "unset"
	}
	return *p
}
