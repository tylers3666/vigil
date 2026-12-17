package winlog

import (
	"strconv"
	"testing"
	"time"

	"github.com/tylers3666/vigil/pkg/event"
)

const ns = `xmlns="http://schemas.microsoft.com/win/2004/08/events/event"`

func sampleXML(provider string, id int, channel, data string) string {
	return `<Event ` + ns + `><System><Provider Name="` + provider + `" Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}"/>` +
		`<EventID>` + strconv.Itoa(id) + `</EventID><Version>2</Version><Level>0</Level><Task>12544</Task>` +
		`<TimeCreated SystemTime="2026-12-17T02:15:04.1234567Z"/><EventRecordID>98765</EventRecordID>` +
		`<Execution ProcessID="788" ThreadID="1234"/><Channel>` + channel + `</Channel><Computer>DESKTOP-LAB</Computer><Security/></System>` +
		data + `</Event>`
}

func eventData(kv ...string) string {
	s := "<EventData>"
	for i := 0; i+1 < len(kv); i += 2 {
		s += `<Data Name="` + kv[i] + `">` + kv[i+1] + `</Data>`
	}
	return s + "</EventData>"
}

var ctx = Context{AgentID: "win-agent", Hostname: "fallback"}

func decodeMap(t *testing.T, x string) event.Event {
	t.Helper()
	r, err := Decode(x)
	if err != nil {
		t.Fatal(err)
	}
	e := ToEvent(r, ctx)
	if err := e.Validate(); err != nil {
		t.Fatalf("invalid event: %v\n%+v", err, e)
	}
	return e
}

func TestDecodeSystemFields(t *testing.T) {
	r, err := Decode(sampleXML(providerSecurity, 4625, "Security", eventData("TargetUserName", "admin")))
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, 12, 17, 2, 15, 4, 123456700, time.UTC)
	if r.EventID != 4625 || r.RecordID != 98765 || r.Channel != "Security" || r.Computer != "DESKTOP-LAB" || !r.Time.Equal(want) {
		t.Fatalf("got %+v", r)
	}
	if r.Data["TargetUserName"] != "admin" {
		t.Fatalf("data = %v", r.Data)
	}
}

func TestDecodeUserData(t *testing.T) {
	x := sampleXML(providerEventLog, 1102, "Security",
		`<UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">`+
			`<SubjectUserSid>S-1-5-21-1-1001</SubjectUserSid><SubjectUserName>tyler</SubjectUserName>`+
			`<SubjectDomainName>DESKTOP-LAB</SubjectDomainName></LogFileCleared></UserData>`)
	e := decodeMap(t, x)
	if e.Action != "log_clear" || e.Severity != 8 || e.User == nil || e.User.Name != "tyler" {
		t.Fatalf("got %+v user=%+v", e, e.User)
	}
}

func TestDecodeRejectsGarbage(t *testing.T) {
	if _, err := Decode("<nope"); err == nil {
		t.Fatal("expected error")
	}
}

func TestFailedLogon(t *testing.T) {
	e := decodeMap(t, sampleXML(providerSecurity, 4625, "Security", eventData(
		"TargetUserName", "Administrator", "TargetDomainName", "DESKTOP-LAB", "LogonType", "3",
		"IpAddress", "203.0.113.50", "IpPort", "49812", "Status", "0xc000006d", "SubStatus", "0xc000006a",
		"WorkstationName", "-",
	)))
	if e.Category != event.CategoryAuth || e.Action != "login" || e.Outcome != event.OutcomeFailure || e.Severity != 3 {
		t.Fatalf("got %s/%s/%s sev %d", e.Category, e.Action, e.Outcome, e.Severity)
	}
	if e.User.Name != "Administrator" || e.Network.SrcIP != "203.0.113.50" || e.Network.SrcPort != 49812 {
		t.Fatalf("user=%+v net=%+v", e.User, e.Network)
	}
	if e.Attributes["logon_type"] != "network" || e.Attributes["sub_status"] != "0xc000006a" {
		t.Fatalf("attributes = %v", e.Attributes)
	}
	if _, ok := e.Attributes["workstation"]; ok {
		t.Fatal(`"-" placeholder should be dropped`)
	}
	if e.Host.Name != "DESKTOP-LAB" || e.Source.Name != "Security" || e.Source.Type != "wineventlog" {
		t.Fatalf("host/source = %+v %+v", e.Host, e.Source)
	}
}

func TestRDPLogonIsHigherSeverity(t *testing.T) {
	e := decodeMap(t, sampleXML(providerSecurity, 4624, "Security", eventData("TargetUserName", "tyler", "LogonType", "10", "IpAddress", "192.0.2.9")))
	if e.Outcome != event.OutcomeSuccess || e.Severity != 2 || e.Attributes["logon_type"] != "remote_interactive" {
		t.Fatalf("got %+v", e)
	}
}

func TestProcessCreation4688(t *testing.T) {
	e := decodeMap(t, sampleXML(providerSecurity, 4688, "Security", eventData(
		"SubjectUserName", "tyler", "NewProcessId", "0x1a2c", "NewProcessName", `C:\Windows\System32\cmd.exe`,
		"CommandLine", `cmd.exe /c whoami`, "ProcessId", "0x2b0", "ParentProcessName", `C:\Windows\explorer.exe`,
	)))
	p := e.Process
	if e.Action != "process_start" || p.PID != 0x1a2c || p.Name != "cmd.exe" || p.ParentPID != 0x2b0 || p.ParentName != "explorer.exe" || p.CommandLine != "cmd.exe /c whoami" {
		t.Fatalf("process = %+v", p)
	}
}

func TestAddToAdministrators(t *testing.T) {
	e := decodeMap(t, sampleXML(providerSecurity, 4732, "Security", eventData(
		"MemberName", "-", "MemberSid", "S-1-5-21-1-1002", "TargetUserName", "Administrators", "SubjectUserName", "tyler",
	)))
	if e.Action != "group_member_add" || e.Severity != 7 || e.Attributes["group"] != "Administrators" {
		t.Fatalf("got %+v", e)
	}
}

func TestSysmonProcessCreate(t *testing.T) {
	e := decodeMap(t, sampleXML(providerSysmon, 1, "Microsoft-Windows-Sysmon/Operational", eventData(
		"ProcessId", "4242", "Image", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		"CommandLine", `powershell -enc SQBFAFgA`, "User", `DESKTOP-LAB\tyler`, "ParentProcessId", "1000",
		"ParentImage", `C:\Windows\System32\cmd.exe`, "Hashes", "SHA256=ABC", "IntegrityLevel", "High",
	)))
	if e.Category != event.CategoryProcess || e.Process.Name != "powershell.exe" || e.Process.PID != 4242 || e.Process.ParentName != "cmd.exe" {
		t.Fatalf("process = %+v", e.Process)
	}
	if e.User.Name != "tyler" || e.User.Domain != "DESKTOP-LAB" || e.Attributes["hashes"] != "SHA256=ABC" {
		t.Fatalf("user=%+v attrs=%v", e.User, e.Attributes)
	}
}

func TestSysmonNetworkConnect(t *testing.T) {
	e := decodeMap(t, sampleXML(providerSysmon, 3, "Microsoft-Windows-Sysmon/Operational", eventData(
		"ProcessId", "4242", "Image", `C:\Temp\beacon.exe`, "Protocol", "tcp", "SourceIp", "10.0.0.5", "SourcePort", "50123",
		"DestinationIp", "198.51.100.66", "DestinationPort", "443", "Initiated", "true",
	)))
	n := e.Network
	if e.Category != event.CategoryNetwork || n.DstIP != "198.51.100.66" || n.DstPort != 443 || n.SrcPort != 50123 || e.Process.Name != "beacon.exe" {
		t.Fatalf("net=%+v proc=%+v", n, e.Process)
	}
}

func TestSysmonDNSAndFile(t *testing.T) {
	dns := decodeMap(t, sampleXML(providerSysmon, 22, "Microsoft-Windows-Sysmon/Operational", eventData("QueryName", "evil.example", "Image", `C:\x.exe`)))
	if dns.Action != "dns_query" || dns.Attributes["dns_query"] != "evil.example" {
		t.Fatalf("dns = %+v", dns)
	}
	file := decodeMap(t, sampleXML(providerSysmon, 11, "Microsoft-Windows-Sysmon/Operational", eventData("TargetFilename", `C:\Users\Public\a.ps1`, "Image", `C:\x.exe`)))
	if file.Category != event.CategoryFile || file.Attributes["file_path"] != `C:\Users\Public\a.ps1` {
		t.Fatalf("file = %+v", file)
	}
}

func TestServiceInstall(t *testing.T) {
	e := decodeMap(t, sampleXML(providerSCM, 7045, "System", eventData("ServiceName", "PSEXESVC", "ImagePath", `%SystemRoot%\PSEXESVC.exe`, "StartType", "demand start")))
	if e.Action != "service_install" || e.Severity != 6 || e.Attributes["service_name"] != "PSEXESVC" {
		t.Fatalf("got %+v", e)
	}
}

func TestUnknownEventKeepsData(t *testing.T) {
	e := decodeMap(t, sampleXML("Some-Provider", 9999, "Application", eventData("Foo", "bar")))
	if e.Category != event.CategoryOther || e.Action != "event_9999" || e.Attributes["data.Foo"] != "bar" || e.Raw == "" {
		t.Fatalf("got %+v", e)
	}
}
