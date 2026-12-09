//go:build linux

package method

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func ownerOf(t *testing.T, path string) (uid, gid int) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat %s: %v", path, err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	return int(st.Uid), int(st.Gid)
}

func TestOpenDirNoSymlinks_CreatesMissingComponents(t *testing.T) {
	target := filepath.Join(t.TempDir(), "a", "b", "cache")
	fd, err := openDirNoSymlinks(target)
	if err != nil {
		t.Fatalf("openDirNoSymlinks: %v", err)
	}
	_ = unix.Close(fd)

	fi, err := os.Stat(target)
	if err != nil || !fi.IsDir() {
		t.Fatalf("expected directory at %s, err=%v", target, err)
	}
	if perm := fi.Mode().Perm(); perm != 0o700 {
		t.Fatalf("created directory mode = %04o, want 0700", perm)
	}
}

func TestOpenDirNoSymlinks_RefusesSymlinks(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}

	for name, path := range map[string]string{
		"final component":        link,
		"intermediate component": filepath.Join(link, "cache"),
	} {
		fd, err := openDirNoSymlinks(path)
		if err == nil {
			_ = unix.Close(fd)
			t.Errorf("%s: expected symlink to be refused", name)
		}
	}
	if _, err := os.Lstat(filepath.Join(real, "cache")); err == nil {
		t.Error("directory was created through a symlink")
	}
}

func TestOpenDirNoSymlinks_RejectsRelativePath(t *testing.T) {
	if fd, err := openDirNoSymlinks("relative/dir"); err == nil {
		_ = unix.Close(fd)
		t.Fatal("expected error for relative path")
	}
}

func TestPrepareCacheDir_SameOwnerIsNoOp(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cache")
	sub := filepath.Join(dir, "tuf", "root")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "root.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(dir, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := prepareCacheDir(dir, os.Getuid(), os.Getgid()); err != nil {
		t.Fatalf("prepareCacheDir: %v", err)
	}
}

// Needs CAP_CHOWN to hand files to another uid, so it only runs as root.
func TestPrepareCacheDir_ChownsTreeAndSkipsUnsafeEntries(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("requires root to chown to another uid")
	}
	const uid, gid = 12345, 12346

	outside := filepath.Join(t.TempDir(), "outside-root-owned")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	dir := filepath.Join(t.TempDir(), "cache")
	sub := filepath.Join(dir, "tuf", "root")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(sub, "root.json")
	if err := os.WriteFile(file, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(dir, "debug.log")
	if err := os.Symlink(outside, symlink); err != nil {
		t.Fatal(err)
	}
	hardlink := filepath.Join(dir, "hardlink")
	if err := os.Link(outside, hardlink); err != nil {
		t.Fatal(err)
	}

	if err := prepareCacheDir(dir, uid, gid); err != nil {
		t.Fatalf("prepareCacheDir: %v", err)
	}

	for _, p := range []string{dir, filepath.Join(dir, "tuf"), sub, file} {
		if u, g := ownerOf(t, p); u != uid || g != gid {
			t.Errorf("%s owner = %d:%d, want %d:%d", p, u, g, uid, gid)
		}
	}
	if u, _ := ownerOf(t, symlink); u != 0 {
		t.Errorf("symlink itself was chowned to uid %d", u)
	}
	for _, p := range []string{outside, hardlink} {
		if u, _ := ownerOf(t, p); u != 0 {
			t.Errorf("%s (shared inode outside the tree) was chowned to uid %d", p, u)
		}
	}
}
