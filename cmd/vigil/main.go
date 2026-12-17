// Command vigil is the analyst's command-line tool.
//
//	vigil search -since 24h -category auth -outcome failure
//	vigil search -src-ip 203.0.113.7 -json
//
// The server and API key come from -server/-api-key or the VIGIL_SERVER and
// VIGIL_API_KEY environment variables.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/tylers3666/vigil/internal/version"
	"github.com/tylers3666/vigil/pkg/event"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "vigil:", err)
		os.Exit(1)
	}
}

const usage = `usage: vigil <command> [flags]

commands:
  search    find events (vigil search -h for filters)
  version   print the version`

func run(args []string, out io.Writer, getenv func(string) string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "search":
		return search(args[1:], out, getenv)
	case "version":
		_, err := fmt.Fprintln(out, "vigil", version.String())
		return err
	default:
		return fmt.Errorf("unknown command %q\n%s", args[0], usage)
	}
}

type searchResponse struct {
	Events []event.Event `json:"events"`
	Next   string        `json:"next"`
}

func search(args []string, out io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("search", flag.ContinueOnError)
	server := fs.String("server", envOr(getenv, "VIGIL_SERVER", "http://localhost:8080"), "ingest service URL")
	apiKey := fs.String("api-key", getenv("VIGIL_API_KEY"), "API key")
	since := fs.String("since", "24h", "how far back to look (duration or RFC 3339 time)")
	until := fs.String("until", "", "end of the time range (duration ago or RFC 3339 time)")
	host := fs.String("host", "", "host name")
	user := fs.String("user", "", "user name")
	category := fs.String("category", "", "auth, process, network, file, system or other")
	action := fs.String("action", "", "e.g. login, process_start")
	outcome := fs.String("outcome", "", "success, failure or unknown")
	srcIP := fs.String("src-ip", "", "source IP address")
	agent := fs.String("agent", "", "agent ID")
	minSev := fs.Int("min-severity", 0, "minimum severity (0-10)")
	text := fs.String("q", "", "text to find in the message")
	limit := fs.Int("limit", 50, "maximum events to show")
	asJSON := fs.Bool("json", false, "print events as JSON lines")
	if err := fs.Parse(args); err != nil {
		return err
	}

	params := url.Values{}
	set := func(k, v string) {
		if v != "" {
			params.Set(k, v)
		}
	}
	set("from", *since)
	set("to", *until)
	set("host", *host)
	set("user", *user)
	set("category", *category)
	set("action", *action)
	set("outcome", *outcome)
	set("src_ip", *srcIP)
	set("agent", *agent)
	set("q", *text)
	if *minSev > 0 {
		params.Set("min_severity", strconv.Itoa(*minSev))
	}

	client := &http.Client{Timeout: 30 * time.Second}
	var events []event.Event
	for len(events) < *limit {
		params.Set("limit", strconv.Itoa(min(*limit-len(events), 1000)))
		page, err := fetch(client, strings.TrimRight(*server, "/")+"/v1/events?"+params.Encode(), *apiKey)
		if err != nil {
			return err
		}
		events = append(events, page.Events...)
		if page.Next == "" {
			break
		}
		params.Set("cursor", page.Next)
	}

	if *asJSON {
		enc := json.NewEncoder(out)
		for _, e := range events {
			if err := enc.Encode(e); err != nil {
				return err
			}
		}
		return nil
	}
	return printTable(out, events)
}

func fetch(client *http.Client, u, apiKey string) (searchResponse, error) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return searchResponse{}, err
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		return searchResponse{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&e)
		return searchResponse{}, fmt.Errorf("server returned %s: %s", resp.Status, e.Error)
	}
	var page searchResponse
	if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
		return searchResponse{}, fmt.Errorf("decode response: %w", err)
	}
	return page, nil
}

func printTable(out io.Writer, events []event.Event) error {
	if len(events) == 0 {
		_, err := fmt.Fprintln(out, "no events found")
		return err
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "TIME (UTC)\tHOST\tEVENT\tOUTCOME\tSEV\tUSER\tSOURCE IP\tMESSAGE")
	for _, e := range events {
		user, src := "-", "-"
		if e.User != nil && e.User.Name != "" {
			user = e.User.Name
		}
		if e.Network != nil && e.Network.SrcIP != "" {
			src = e.Network.SrcIP
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s/%s\t%s\t%d\t%s\t%s\t%s\n",
			e.Timestamp.UTC().Format("2006-01-02 15:04:05"), e.Host.Name, e.Category, e.Action,
			e.Outcome, e.Severity, user, src, truncate(e.Message, 80))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	noun := "events"
	if len(events) == 1 {
		noun = "event"
	}
	_, err := fmt.Fprintf(out, "\n%d %s\n", len(events), noun)
	return err
}

func truncate(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

func envOr(getenv func(string) string, key, def string) string {
	if v := getenv(key); v != "" {
		return v
	}
	return def
}
