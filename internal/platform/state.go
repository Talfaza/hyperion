package platform

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// StateDir is the only place Hyperion Trace ever writes: the state `watch`
// keeps across restarts when it is given --state-dir. Everything else in the
// tool is read-only (internal/policy enforces both).
//
//   - The directory, and each missing parent, is created 0700. It must be a
//     real directory (not a symlink) owned by root or the running user with
//     no group or other access, and every ancestor must be writable only by
//     root, so no one else can swap it out from under us.
//   - Files are written whole and atomically (temp file opened O_EXCL and
//     O_NOFOLLOW at 0600, fsync, rename, fsync of the directory), so a crash
//     leaves the old version or the new one, never half of one.
//   - Names are plain file names: nothing can be written outside the
//     directory.
type StateDir struct {
	path string
	uid  int
}

var ErrUntrustedStateDir = errors.New("state directory is not safe to use")

// OpenStateDir creates (if needed) and checks the state directory.
func OpenStateDir(path string) (*StateDir, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("state directory %q must be an absolute path", path)
	}
	path = filepath.Clean(path)
	uid := os.Geteuid()
	if err := mkdirStrict(path); err != nil {
		return nil, err
	}
	if err := checkAncestors(path); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !info.IsDir() || info.Mode()&fs.ModeSymlink != 0:
		return nil, fmt.Errorf("%s is not a directory: %w", path, ErrUntrustedStateDir)
	case !ok || (st.Uid != 0 && int(st.Uid) != uid):
		return nil, fmt.Errorf("%s must be owned by root: %w", path, ErrUntrustedStateDir)
	case info.Mode().Perm()&0o077 != 0:
		return nil, fmt.Errorf("%s has mode %04o, want 0700 (no group or other access): %w", path, info.Mode().Perm(), ErrUntrustedStateDir)
	}
	return &StateDir{path: path, uid: uid}, nil
}

// checkAncestors requires every parent of path to be a root-owned real
// directory writable only by root. Tests swap it: their directories live
// under the world-writable /tmp.
var checkAncestors = func(path string) error {
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || info.Mode().Perm()&0o022 != 0 || info.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s: parent %s must be a root-owned directory writable only by root: %w", path, dir, ErrUntrustedStateDir)
		}
		if dir == "/" {
			return nil
		}
	}
}

// mkdirStrict creates path and any missing parents with mode 0700, never
// through a symlink.
func mkdirStrict(path string) error {
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symlink: %w", path, ErrUntrustedStateDir)
		}
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if parent := filepath.Dir(path); parent != path {
		if err := mkdirStrict(parent); err != nil {
			return err
		}
	}
	// #nosec G301 -- 0700: the state directory and its new parents are private.
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return nil
}

func (d *StateDir) file(name string) (string, error) {
	if name == "" || name != filepath.Base(name) || strings.HasPrefix(name, ".") {
		return "", fmt.Errorf("invalid state file name %q", name)
	}
	return filepath.Join(d.path, name), nil
}

// Path is the directory.
func (d *StateDir) Path() string { return d.path }

// ReadFile reads a state file of at most max bytes. It must be a regular
// file owned by root or the running user, with no group or other access.
func (d *StateDir) ReadFile(name string, max int64) ([]byte, error) {
	p, err := d.file(name)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0) // #nosec G304 -- p is a plain name inside the checked state directory
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !info.Mode().IsRegular():
		return nil, fmt.Errorf("%s: %w", p, ErrNotRegular)
	case !ok || (st.Uid != 0 && int(st.Uid) != d.uid) || info.Mode().Perm()&0o077 != 0:
		return nil, fmt.Errorf("%s: must be owned by root with mode 0600: %w", p, ErrUntrustedStateDir)
	case info.Size() > max:
		return nil, fmt.Errorf("%s: %w", p, ErrOverLimit)
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s: %w", p, ErrOverLimit)
	}
	return data, nil
}

// WriteFile replaces a state file atomically with data, mode 0600.
func (d *StateDir) WriteFile(name string, data []byte) (err error) {
	p, err := d.file(name)
	if err != nil {
		return err
	}
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return err
	}
	tmp := filepath.Join(d.path, "."+name+"."+hex.EncodeToString(suffix))
	// #nosec G304 -- a fresh name inside the checked state directory; O_EXCL and O_NOFOLLOW refuse anything already there.
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp) // best effort: the temp name is ours
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, p); err != nil {
		return err
	}
	// Make the rename itself durable.
	dir, err := os.OpenFile(d.path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0) // #nosec G304 -- the checked state directory
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
