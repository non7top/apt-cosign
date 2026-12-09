//go:build linux

package method

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// dropPrivileges drops root privileges to username, mimicking apt's
// DropPrivileges() in apt-pkg/contrib/fileutl.cc.
func dropPrivileges(username, cacheDir string) error {
	if os.Getuid() != 0 && os.Geteuid() != 0 {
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

	// Set PR_SET_NO_NEW_PRIVS (38) so child processes cannot acquire new privileges.
	_, _, _ = syscall.RawSyscall(syscall.SYS_PRCTL, 38, 1, 0)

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
