package winlog

import (
	"log/slog"
	"time"
)

// Reader follows one event log channel, such as "Security" or
// "Microsoft-Windows-Sysmon/Operational".
type Reader struct {
	Channel      string
	PollInterval time.Duration
	// AfterRecordID resumes after this record when HasResume is true.
	AfterRecordID uint64
	HasResume     bool
	// FromStart reads existing events when there is no saved position.
	// Otherwise reading starts with the next new event.
	FromStart bool
	Log       *slog.Logger
}
