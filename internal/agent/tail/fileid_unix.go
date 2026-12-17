//go:build !windows

package tail

import (
	"fmt"
	"os"
	"syscall"
)

// fileID returns a string that identifies the file itself rather than its
// name (device and inode on Unix), so rotation can be detected.
func fileID(_ string, fi os.FileInfo) string {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%d:%d", st.Dev, st.Ino)
	}
	return ""
}

// openShared opens the file for reading. On Unix an open file can always be
// renamed or deleted by others.
func openShared(path string) (*os.File, error) {
	return os.Open(path) // #nosec G304 -- path comes from the agent config
}
