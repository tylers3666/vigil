//go:build windows

package winlog

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ErrUnsupported is never returned on Windows.
var ErrUnsupported = errors.New("unsupported")

var (
	wevtapi       = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtQuery  = wevtapi.NewProc("EvtQuery")
	procEvtNext   = wevtapi.NewProc("EvtNext")
	procEvtRender = wevtapi.NewProc("EvtRender")
	procEvtClose  = wevtapi.NewProc("EvtClose")
)

const (
	evtQueryChannelPath      = 0x1
	evtQueryForwardDirection = 0x100
	evtQueryReverseDirection = 0x200
	evtRenderEventXML        = 1
	batchSize                = 64
	nextTimeoutMs            = 1000
)

type evtHandle uintptr

func evtClose(h evtHandle) {
	if h != 0 {
		_, _, _ = procEvtClose.Call(uintptr(h))
	}
}

func evtQuery(channel, query string, flags uint32) (evtHandle, error) {
	c, err := windows.UTF16PtrFromString(channel)
	if err != nil {
		return 0, err
	}
	q, err := windows.UTF16PtrFromString(query)
	if err != nil {
		return 0, err
	}
	h, _, callErr := procEvtQuery.Call(0, uintptr(unsafe.Pointer(c)), uintptr(unsafe.Pointer(q)), uintptr(flags))
	if h == 0 {
		return 0, fmt.Errorf("EvtQuery %s: %w", channel, callErr)
	}
	return evtHandle(h), nil
}

// evtNext returns up to batchSize event handles; an empty slice means no more.
func evtNext(rs evtHandle) ([]evtHandle, error) {
	handles := make([]evtHandle, batchSize)
	var returned uint32
	ok, _, callErr := procEvtNext.Call(uintptr(rs), batchSize, uintptr(unsafe.Pointer(&handles[0])),
		nextTimeoutMs, 0, uintptr(unsafe.Pointer(&returned)))
	if ok == 0 {
		if errors.Is(callErr, windows.ERROR_NO_MORE_ITEMS) || errors.Is(callErr, windows.ERROR_TIMEOUT) {
			return nil, nil
		}
		return nil, fmt.Errorf("EvtNext: %w", callErr)
	}
	return handles[:returned], nil
}

// renderXML renders an event handle as XML.
func renderXML(h evtHandle) (string, error) {
	var used, props uint32
	buf := make([]uint16, 4096)
	for {
		ok, _, callErr := procEvtRender.Call(0, uintptr(h), evtRenderEventXML,
			uintptr(len(buf)*2), uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
		if ok != 0 {
			return windows.UTF16ToString(buf[:used/2]), nil
		}
		if errors.Is(callErr, windows.ERROR_INSUFFICIENT_BUFFER) {
			buf = make([]uint16, used/2+1)
			continue
		}
		return "", fmt.Errorf("EvtRender: %w", callErr)
	}
}

// latestRecordID returns the newest record ID in the channel, or 0 if empty.
func latestRecordID(channel string) (uint64, error) {
	rs, err := evtQuery(channel, "*", evtQueryChannelPath|evtQueryReverseDirection)
	if err != nil {
		return 0, err
	}
	defer evtClose(rs)
	hs, err := evtNext(rs)
	if err != nil || len(hs) == 0 {
		return 0, err
	}
	defer func() {
		for _, h := range hs {
			evtClose(h)
		}
	}()
	x, err := renderXML(hs[0])
	if err != nil {
		return 0, err
	}
	rec, err := Decode(x)
	if err != nil {
		return 0, err
	}
	return rec.RecordID, nil
}

// Run polls the channel for records newer than the last one read and sends
// them to out until ctx is cancelled.
func (r *Reader) Run(ctx context.Context, out chan<- Record) error {
	log := r.Log
	if log == nil {
		log = slog.Default()
	}
	poll := r.PollInterval
	if poll <= 0 {
		poll = time.Second
	}

	after := r.AfterRecordID
	if !r.HasResume && !r.FromStart {
		id, err := latestRecordID(r.Channel)
		if err != nil {
			return fmt.Errorf("open channel %q (reading Security needs an elevated prompt): %w", r.Channel, err)
		}
		after = id
	}
	log.Info("reading event log", "channel", r.Channel, "after_record_id", after)

	for {
		next, err := r.readSince(ctx, after, out)
		if err != nil {
			log.Warn("event log read failed", "channel", r.Channel, "err", err)
		}
		// A cleared log restarts numbering; follow it rather than stall.
		if latest, lerr := latestRecordID(r.Channel); lerr == nil && latest < next {
			log.Info("event log was cleared; starting over", "channel", r.Channel)
			next = 0
		}
		after = next
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(poll):
		}
	}
}

// readSince sends every record after the given ID and returns the last ID sent.
func (r *Reader) readSince(ctx context.Context, after uint64, out chan<- Record) (uint64, error) {
	query := fmt.Sprintf("*[System[EventRecordID>%d]]", after)
	rs, err := evtQuery(r.Channel, query, evtQueryChannelPath|evtQueryForwardDirection)
	if err != nil {
		return after, err
	}
	defer evtClose(rs)

	for {
		hs, err := evtNext(rs)
		if err != nil || len(hs) == 0 {
			return after, err
		}
		for _, h := range hs {
			x, rerr := renderXML(h)
			evtClose(h)
			if rerr != nil {
				r.Log.Warn("render failed", "channel", r.Channel, "err", rerr)
				continue
			}
			rec, derr := Decode(x)
			if derr != nil {
				r.Log.Warn("decode failed", "channel", r.Channel, "err", derr)
				continue
			}
			select {
			case out <- rec:
				after = rec.RecordID
			case <-ctx.Done():
				return after, nil
			}
		}
	}
}
