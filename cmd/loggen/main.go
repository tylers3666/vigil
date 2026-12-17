// Command loggen writes a realistic auth.log for demos: a backfilled story
// (admin activity, scanner noise and an SSH intrusion) followed, with
// -follow, by a trickle of live background noise.
//
//	loggen -out /var/lib/vigil/logs/auth.log -follow
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/tylers3666/vigil/internal/loggen"
)

func main() {
	out := flag.String("out", "auth.log", "file to append to")
	follow := flag.Bool("follow", false, "after the story, keep appending background noise")
	every := flag.Duration("every", 30*time.Second, "how often to add noise with -follow")
	seed := flag.Uint64("seed", uint64(time.Now().UnixNano()), "random seed (fix it for repeatable output)") // #nosec G115 -- any value is a fine seed
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *out, *follow, *every, *seed); err != nil {
		fmt.Fprintln(os.Stderr, "loggen:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, path string, follow bool, every time.Duration, seed uint64) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640) // #nosec G302 G304 -- demo log readable by the agent group; operator-chosen path
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	g := loggen.New(seed)
	story := g.Story(time.Now())
	if err := write(f, story); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "loggen: wrote %d lines to %s\n", len(story), path)

	for follow {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(every):
		}
		if err := write(f, g.Noise(time.Now(), 1)); err != nil {
			return err
		}
	}
	return nil
}

func write(f *os.File, lines []loggen.Line) error {
	w := bufio.NewWriter(f)
	for _, l := range lines {
		if _, err := w.WriteString(l.Text + "\n"); err != nil {
			return err
		}
	}
	return w.Flush()
}
