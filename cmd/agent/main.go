// Command agent is the log collector. It tails log sources on a host,
// converts records into the common event format and ships them to the
// ingest service.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/tylers3666/vigil/internal/agent"
	"github.com/tylers3666/vigil/internal/agent/config"
	"github.com/tylers3666/vigil/internal/version"
)

func main() {
	configPath := flag.String("config", "vigil-agent.yaml", "path to the config file")
	check := flag.Bool("check", false, "validate the config file and exit")
	debug := flag.Bool("debug", false, "enable debug logging")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("vigil-agent", version.String())
		return
	}

	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if *check {
		fmt.Println("config OK")
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Info("vigil-agent starting", "version", version.Version, "config", *configPath)
	if err := agent.Run(ctx, cfg, log); err != nil {
		log.Error("agent failed", "err", err)
		os.Exit(1)
	}
}
