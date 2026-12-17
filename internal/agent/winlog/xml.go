// Package winlog reads the Windows Event Log and maps well-known security
// events (Security auditing, System, Sysmon) into common events.
//
// The XML decoding and mapping in this file are platform-independent so they
// can be tested anywhere; only the reader that talks to wevtapi.dll is
// Windows-specific.
package winlog

import (
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Record is a decoded Windows event.
type Record struct {
	Provider string
	EventID  int
	Level    int
	Time     time.Time
	RecordID uint64
	Channel  string
	Computer string
	Data     map[string]string // EventData or UserData fields by name
	XML      string
}

type xmlEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID     string `xml:"EventID"`
		Level       string `xml:"Level"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		EventRecordID uint64 `xml:"EventRecordID"`
		Channel       string `xml:"Channel"`
		Computer      string `xml:"Computer"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
	UserData struct {
		Inner []struct {
			Fields []struct {
				XMLName xml.Name
				Value   string `xml:",chardata"`
			} `xml:",any"`
		} `xml:",any"`
	} `xml:"UserData"`
}

// Decode parses one event rendered as XML by EvtRender.
func Decode(raw string) (Record, error) {
	var x xmlEvent
	if err := xml.Unmarshal([]byte(raw), &x); err != nil {
		return Record{}, fmt.Errorf("decode event xml: %w", err)
	}
	id, err := strconv.Atoi(strings.TrimSpace(x.System.EventID))
	if err != nil {
		return Record{}, fmt.Errorf("bad EventID %q", x.System.EventID)
	}
	ts, err := time.Parse(time.RFC3339Nano, x.System.TimeCreated.SystemTime)
	if err != nil {
		return Record{}, fmt.Errorf("bad TimeCreated %q", x.System.TimeCreated.SystemTime)
	}
	level, _ := strconv.Atoi(strings.TrimSpace(x.System.Level))

	r := Record{
		Provider: x.System.Provider.Name,
		EventID:  id,
		Level:    level,
		Time:     ts.UTC(),
		RecordID: x.System.EventRecordID,
		Channel:  x.System.Channel,
		Computer: x.System.Computer,
		Data:     map[string]string{},
		XML:      raw,
	}
	for i, d := range x.EventData.Data {
		name := d.Name
		if name == "" {
			name = "param" + strconv.Itoa(i+1) // classic events use unnamed <Data>
		}
		r.Data[name] = strings.TrimSpace(d.Value)
	}
	for _, in := range x.UserData.Inner {
		for _, f := range in.Fields {
			r.Data[f.XMLName.Local] = strings.TrimSpace(f.Value)
		}
	}
	return r, nil
}
