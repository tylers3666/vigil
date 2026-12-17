//go:build !windows

package winlog

import (
	"context"
	"errors"
)

// ErrUnsupported is returned when the Windows Event Log is read on another OS.
var ErrUnsupported = errors.New("wineventlog inputs only work on Windows")

// Run is only implemented on Windows.
func (r *Reader) Run(_ context.Context, _ chan<- Record) error {
	return ErrUnsupported
}
