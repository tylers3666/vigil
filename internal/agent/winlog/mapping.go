package winlog

import (
	"sort"
	"strconv"
	"strings"

	"github.com/tylers3666/vigil/pkg/event"
)

const (
	providerSecurity = "Microsoft-Windows-Security-Auditing"
	providerSysmon   = "Microsoft-Windows-Sysmon"
	providerSCM      = "Service Control Manager"
	providerEventLog = "Microsoft-Windows-Eventlog"
)

// Context describes the agent, for filling in source and host fields.
type Context struct {
	AgentID  string
	Hostname string
}

// logonTypes names the LogonType values from 4624/4625.
var logonTypes = map[string]string{
	"2": "interactive", "3": "network", "4": "batch", "5": "service", "7": "unlock",
	"8": "network_cleartext", "9": "new_credentials", "10": "remote_interactive", "11": "cached_interactive",
}

// ToEvent maps a Windows record to a common event. Events without a specific
// mapping become generic events that keep all their data fields.
func ToEvent(r Record, c Context) event.Event {
	e := event.New(r.Time)
	e.Source = event.Source{Agent: c.AgentID, Type: "wineventlog", Name: r.Channel}
	e.Host = event.Host{Name: r.Computer, OS: "windows"}
	if e.Host.Name == "" {
		e.Host.Name = c.Hostname
	}
	e.Raw = r.XML
	e.Attributes = map[string]string{
		"event_id":  strconv.Itoa(r.EventID),
		"provider":  r.Provider,
		"record_id": strconv.FormatUint(r.RecordID, 10),
	}

	d := r.Data
	mapped := true
	switch {
	case r.Provider == providerSecurity:
		mapped = mapSecurity(&e, r.EventID, d)
	case r.Provider == providerSysmon:
		mapped = mapSysmon(&e, r.EventID, d)
	case r.Provider == providerSCM && r.EventID == 7045:
		e.Category, e.Action, e.Outcome, e.Severity = event.CategorySystem, "service_install", event.OutcomeSuccess, 6
		e.Process = &event.Process{Path: d["ImagePath"]}
		attr(&e, d, "ServiceName", "service_name", "StartType", "start_type", "AccountName", "service_account")
		e.Message = "Service installed: " + d["ServiceName"]
	case r.Provider == providerEventLog && r.EventID == 1102:
		e.Category, e.Action, e.Outcome, e.Severity = event.CategorySystem, "log_clear", event.OutcomeSuccess, 8
		e.User = user(d["SubjectUserName"], d["SubjectDomainName"], d["SubjectUserSid"])
		e.Message = "Security log cleared"
	default:
		mapped = false
	}
	if !mapped {
		e.Category = event.CategoryOther
		e.Action = "event_" + strconv.Itoa(r.EventID)
		e.Severity = levelSeverity(r.Level)
		keepData(&e, d)
	}
	if e.Message == "" {
		e.Message = r.Provider + " event " + strconv.Itoa(r.EventID)
	}
	return e
}

func mapSecurity(e *event.Event, id int, d map[string]string) bool {
	switch id {
	case 4624, 4625:
		e.Category, e.Action = event.CategoryAuth, "login"
		e.User = user(d["TargetUserName"], d["TargetDomainName"], d["TargetUserSid"])
		e.Network = netSrc(d["IpAddress"], d["IpPort"])
		lt := logonTypes[d["LogonType"]]
		attr(e, d, "WorkstationName", "workstation", "LogonProcessName", "logon_process", "AuthenticationPackageName", "auth_package")
		if lt != "" {
			e.Attributes["logon_type"] = lt
		}
		if id == 4624 {
			e.Outcome, e.Severity = event.OutcomeSuccess, 1
			if lt == "remote_interactive" {
				e.Severity = 2
			}
			e.Message = "Logon succeeded for " + d["TargetUserName"]
		} else {
			e.Outcome, e.Severity = event.OutcomeFailure, 3
			attr(e, d, "Status", "status", "SubStatus", "sub_status", "FailureReason", "failure_reason")
			e.Message = "Logon failed for " + d["TargetUserName"]
		}
	case 4634, 4647:
		e.Category, e.Action, e.Outcome = event.CategoryAuth, "logout", event.OutcomeSuccess
		e.User = user(d["TargetUserName"], d["TargetDomainName"], d["TargetUserSid"])
	case 4672:
		e.Category, e.Action, e.Outcome, e.Severity = event.CategoryAuth, "privileged_logon", event.OutcomeSuccess, 2
		e.User = user(d["SubjectUserName"], d["SubjectDomainName"], d["SubjectUserSid"])
		attr(e, d, "PrivilegeList", "privileges")
	case 4688:
		e.Category, e.Action, e.Outcome, e.Severity = event.CategoryProcess, "process_start", event.OutcomeSuccess, 1
		e.User = user(d["SubjectUserName"], d["SubjectDomainName"], d["SubjectUserSid"])
		e.Process = &event.Process{
			PID:         num(d["NewProcessId"]),
			Path:        d["NewProcessName"],
			Name:        base(d["NewProcessName"]),
			CommandLine: d["CommandLine"],
			ParentPID:   num(d["ProcessId"]),
			ParentName:  base(d["ParentProcessName"]),
		}
		e.Message = "Process started: " + e.Process.Name
	case 4720, 4726:
		e.Category, e.Outcome, e.Severity = event.CategoryAuth, event.OutcomeSuccess, 4
		e.Action = "user_create"
		if id == 4726 {
			e.Action = "user_delete"
		}
		e.User = user(d["TargetUserName"], d["TargetDomainName"], d["TargetSid"])
		e.Attributes["actor"] = d["SubjectUserName"]
	case 4728, 4732, 4756:
		e.Category, e.Action, e.Outcome, e.Severity = event.CategoryAuth, "group_member_add", event.OutcomeSuccess, 5
		e.User = user(memberName(d["MemberName"]), "", d["MemberSid"])
		e.Attributes["group"] = d["TargetUserName"]
		e.Attributes["actor"] = d["SubjectUserName"]
		if strings.EqualFold(d["TargetUserName"], "Administrators") {
			e.Severity = 7
		}
	case 4740:
		e.Category, e.Action, e.Outcome, e.Severity = event.CategoryAuth, "account_lockout", event.OutcomeFailure, 5
		e.User = user(d["TargetUserName"], d["TargetDomainName"], d["TargetSid"])
	case 4698:
		e.Category, e.Action, e.Outcome, e.Severity = event.CategorySystem, "scheduled_task_create", event.OutcomeSuccess, 5
		e.User = user(d["SubjectUserName"], d["SubjectDomainName"], d["SubjectUserSid"])
		attr(e, d, "TaskName", "task_name")
	case 1102:
		e.Category, e.Action, e.Outcome, e.Severity = event.CategorySystem, "log_clear", event.OutcomeSuccess, 8
		e.User = user(d["SubjectUserName"], d["SubjectDomainName"], d["SubjectUserSid"])
	default:
		return false
	}
	return true
}

func mapSysmon(e *event.Event, id int, d map[string]string) bool {
	u := sysmonUser(d["User"])
	switch id {
	case 1:
		e.Category, e.Action, e.Outcome, e.Severity = event.CategoryProcess, "process_start", event.OutcomeSuccess, 1
		e.User = u
		e.Process = &event.Process{
			PID: num(d["ProcessId"]), Path: d["Image"], Name: base(d["Image"]), CommandLine: d["CommandLine"],
			ParentPID: num(d["ParentProcessId"]), ParentName: base(d["ParentImage"]),
		}
		attr(e, d, "Hashes", "hashes", "ParentCommandLine", "parent_command_line", "IntegrityLevel", "integrity_level",
			"CurrentDirectory", "cwd")
		e.Message = "Process started: " + e.Process.Name
	case 3:
		e.Category, e.Action, e.Outcome, e.Severity = event.CategoryNetwork, "connection_open", event.OutcomeSuccess, 1
		e.User = u
		e.Process = &event.Process{PID: num(d["ProcessId"]), Path: d["Image"], Name: base(d["Image"])}
		e.Network = &event.Network{
			SrcIP: d["SourceIp"], SrcPort: num(d["SourcePort"]),
			DstIP: d["DestinationIp"], DstPort: num(d["DestinationPort"]),
			Protocol: d["Protocol"],
		}
		attr(e, d, "DestinationHostname", "dst_hostname", "Initiated", "initiated")
	case 11:
		e.Category, e.Action, e.Outcome = event.CategoryFile, "file_create", event.OutcomeSuccess
		e.User = u
		e.Process = &event.Process{PID: num(d["ProcessId"]), Path: d["Image"], Name: base(d["Image"])}
		attr(e, d, "TargetFilename", "file_path")
	case 22:
		e.Category, e.Action, e.Outcome = event.CategoryNetwork, "dns_query", event.OutcomeSuccess
		e.User = u
		e.Process = &event.Process{PID: num(d["ProcessId"]), Path: d["Image"], Name: base(d["Image"])}
		attr(e, d, "QueryName", "dns_query", "QueryResults", "dns_answers")
	default:
		return false
	}
	return true
}

// attr copies data fields to attributes: pairs of (data name, attribute name).
func attr(e *event.Event, d map[string]string, pairs ...string) {
	for i := 0; i+1 < len(pairs); i += 2 {
		if v := d[pairs[i]]; v != "" && v != "-" {
			e.Attributes[pairs[i+1]] = v
		}
	}
}

// keepData copies all data fields into attributes, prefixed, in a stable order.
func keepData(e *event.Event, d map[string]string) {
	keys := make([]string, 0, len(d))
	for k := range d {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		if i >= 50 {
			break // the full XML is in raw anyway
		}
		e.Attributes["data."+k] = d[k]
	}
}

func user(name, domain, sid string) *event.User {
	if name == "" || name == "-" {
		return nil
	}
	if domain == "-" {
		domain = ""
	}
	return &event.User{Name: name, Domain: domain, ID: sid}
}

// sysmonUser splits Sysmon's "DOMAIN\user".
func sysmonUser(s string) *event.User {
	if s == "" {
		return nil
	}
	if dom, name, ok := strings.Cut(s, `\`); ok {
		return &event.User{Name: name, Domain: dom}
	}
	return &event.User{Name: s}
}

// memberName pulls the CN out of a distinguished name, if it is one.
func memberName(dn string) string {
	if strings.HasPrefix(dn, "CN=") {
		n, _, _ := strings.Cut(strings.TrimPrefix(dn, "CN="), ",")
		return n
	}
	return dn
}

func netSrc(ip, port string) *event.Network {
	if ip == "" || ip == "-" {
		return nil
	}
	return &event.Network{SrcIP: ip, SrcPort: num(port)}
}

// num parses decimal or 0x-prefixed hex, returning 0 on failure.
func num(s string) int {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 0, 64)
	if err != nil {
		return 0
	}
	return int(n)
}

// base returns the file name from a Windows path.
func base(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func levelSeverity(level int) int {
	switch level {
	case 1:
		return 8 // critical
	case 2:
		return 5 // error
	case 3:
		return 3 // warning
	default:
		return 0
	}
}
