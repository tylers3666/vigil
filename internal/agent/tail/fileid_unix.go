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
