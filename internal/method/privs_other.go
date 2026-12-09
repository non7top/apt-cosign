//go:build !linux

package method

import (
	"fmt"
	"os"
	"runtime"
)

// dropPrivileges is not implemented off Linux; running as root must fail
// rather than carry on with full privileges.
func dropPrivileges(username, cacheDir string) error {
	if os.Getuid() != 0 && os.Geteuid() != 0 {
		return nil
	}
	if username == "" || username == "root" {
		return nil
	}
	return fmt.Errorf("dropping privileges to %q is not supported on %s; set APT::Sandbox::User to root or Debug::NoDropPrivs to run without a sandbox user", username, runtime.GOOS)
}
