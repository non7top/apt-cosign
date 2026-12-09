//go:build linux

package method

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// prepareCacheDir creates dir if needed and hands it, and everything below
// it, to uid:gid. It runs as root while the directory may already belong to
// the sandbox user, so every step works on file descriptors and refuses
// symlinks: a path-based chown here would let that user redirect it to any
// file on the system.
func prepareCacheDir(dir string, uid, gid int) error {
	fd, err := openDirNoSymlinks(dir)
	if err != nil {
		return fmt.Errorf("cache directory %q: %w", dir, err)
	}
	defer unix.Close(fd)
	if err := chownTree(fd, uid, gid); err != nil {
		return fmt.Errorf("cache directory %q: %w", dir, err)
	}
	return nil
}

// openDirNoSymlinks opens the absolute path one component at a time with
// O_NOFOLLOW, creating missing components with mode 0700.
func openDirNoSymlinks(path string) (int, error) {
	if !filepath.IsAbs(path) {
		return -1, errors.New("path must be absolute")
	}
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, name := range strings.Split(filepath.Clean(path), "/") {
		if name == "" {
			continue
		}
		next, err := unix.Openat(fd, name, flags, 0)
		if errors.Is(err, unix.ENOENT) {
			if err = unix.Mkdirat(fd, name, 0o700); err == nil || errors.Is(err, unix.EEXIST) {
				next, err = unix.Openat(fd, name, flags, 0)
			}
		}
		_ = unix.Close(fd)
		if err != nil {
			return -1, fmt.Errorf("component %q (symlinks are refused): %w", name, err)
		}
		fd = next
	}
	return fd, nil
}

// chownTree chowns the directory behind dirfd and everything below it.
// Symlinks, special files and files with several hard links are skipped
// because their inode may be shared with a file outside the tree.
func chownTree(dirfd, uid, gid int) error {
	if err := unix.Fchown(dirfd, uid, gid); err != nil {
		return err
	}

	dup, err := unix.FcntlInt(uintptr(dirfd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	dir := os.NewFile(uintptr(dup), "cachedir")
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return err
	}

	var errs []error
	for _, entry := range entries {
		if err := chownEntry(dirfd, entry.Name(), uid, gid); err != nil && !errors.Is(err, unix.ENOENT) {
			errs = append(errs, fmt.Errorf("%s: %w", entry.Name(), err))
		}
	}
	return errors.Join(errs...)
}

func chownEntry(dirfd int, name string, uid, gid int) error {
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		// ELOOP is a symlink, ENXIO a socket: neither is ours to chown.
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENXIO) {
			return nil
		}
		return err
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		return chownTree(fd, uid, gid)
	case unix.S_IFREG:
		if st.Nlink != 1 {
			return nil
		}
		return unix.Fchown(fd, uid, gid)
	}
	return nil
}
