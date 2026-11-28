//go:build !windows

package vault

import (
	"fmt"
	"os"
	"syscall"
)

// checkOwnedByMe refuses a path owned by another user.
func checkOwnedByMe(path string, fi os.FileInfo) error {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("vault: %s is not owned by the current user", path)
	}
	return nil
}
