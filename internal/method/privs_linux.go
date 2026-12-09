//go:build linux

package method

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

const prSetNoNewPrivs = 38

// setNoNewPrivs sets PR_SET_NO_NEW_PRIVS on every OS thread, so neither this
// process nor its children can gain privileges through exec.
func setNoNewPrivs() error {
	if _, _, errno := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0); errno != 0 {
		return errno
	}
	return nil
}

// hasRootIdentity reports whether any real, effective or saved uid or gid is 0.
func hasRootIdentity() bool {
	ruid, euid, suid := unix.Getresuid()
	rgid, egid, sgid := unix.Getresgid()
	return isAnyZero(ruid, euid, suid, rgid, egid, sgid)
}

func isAnyZero(ids ...int) bool {
	for _, id := range ids {
		if id == 0 {
			return true
		}
	}
	return false
}

// dropPrivileges drops root privileges to username, mimicking apt's
// DropPrivileges() in apt-pkg/contrib/fileutl.cc.
func dropPrivileges(username, cacheDir string) error {
	if !hasRootIdentity() {
		return nil
	}
	if username == "" || username == "root" {
		return nil
	}

	u, err := user.Lookup(username)
	if err != nil {
		return fmt.Errorf("No user %s, can not drop rights", username)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return fmt.Errorf("invalid uid %q for user %s: %w", u.Uid, username, err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return fmt.Errorf("invalid gid %q for user %s: %w", u.Gid, username, err)
	}

	// Hand the cache directory (including leftovers from root-owned runs) to
	// the unprivileged user while still root.
	if cacheDir != "" {
		if err := prepareCacheDir(cacheDir, uid, gid); err != nil {
			return err
		}
	}

	if err := setNoNewPrivs(); err != nil {
		return fmt.Errorf("prctl: Failed to set no_new_privs: %w", err)
	}

	// Clear supplementary groups and set gid before uid, matching apt.
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return fmt.Errorf("setgroups: Failed to setgroups: %w", err)
	}
	if err := syscall.Setresgid(gid, gid, gid); err != nil {
		return fmt.Errorf("setresgid: Failed to set new group ids: %w", err)
	}
	if err := syscall.Setresuid(uid, uid, uid); err != nil {
		return fmt.Errorf("setresuid: Failed to set new user ids: %w", err)
	}

	if os.Getgid() != gid {
		return fmt.Errorf("Could not switch group")
	}
	if os.Getegid() != gid {
		return fmt.Errorf("Could not switch effective group")
	}
	if os.Getuid() != uid {
		return fmt.Errorf("Could not switch user")
	}
	if os.Geteuid() != uid {
		return fmt.Errorf("Could not switch effective user")
	}

	return nil
}
