// Command ingest is the ingest service. It receives event batches from
// agents, validates and stores them, and serves searches.
//
// Configuration is by environment variable:
//
//	INGEST_ADDR            listen address (default :8080)
//	DATABASE_URL           PostgreSQL URL; if unset, events are kept in memory
//	INGEST_API_KEYS        comma-separated API keys accepted from agents and the CLI
//	INGEST_ALLOW_NO_AUTH   "true" to run without API keys (local experiments only)
//	RETENTION_DAYS         drop events older than this many days (default 30, 0 keeps forever)
//	TLS_CERT_FILE          serve HTTPS with this certificate...
//	TLS_KEY_FILE           ...and key
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tylers3666/vigil/internal/ingest/api"
	"github.com/tylers3666/vigil/internal/ingest/store"
	"github.com/tylers3666/vigil/internal/version"
)

type config struct {
	Addr          string
	DatabaseURL   string
	APIKeys       []string
	AllowNoAuth   bool
	RetentionDays int
	TLSCert       string
	TLSKey        string
}

func loadConfig(getenv func(string) string) (config, error) {
	c := config{
		Addr:          getenv("INGEST_ADDR"),
		DatabaseURL:   getenv("DATABASE_URL"),
		AllowNoAuth:   getenv("INGEST_ALLOW_NO_AUTH") == "true",
		RetentionDays: 30,
		TLSCert:       getenv("TLS_CERT_FILE"),
		TLSKey:        getenv("TLS_KEY_FILE"),
	}
	if c.Addr == "" {
		c.Addr = ":8080"
	}
	for _, k := range strings.Split(getenv("INGEST_API_KEYS"), ",") {
		if k = strings.TrimSpace(k); k != "" {
			c.APIKeys = append(c.APIKeys, k)
		}
	}
	if len(c.APIKeys) == 0 && !c.AllowNoAuth {
		return c, errors.New("set INGEST_API_KEYS (or INGEST_ALLOW_NO_AUTH=true for local experiments)")
	}
	for _, k := range c.APIKeys {
		if len(k) < 16 {
			return c, errors.New("each API key must be at least 16 characters")
		}
	}
	if s := getenv("RETENTION_DAYS"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return c, errors.New("RETENTION_DAYS must be a whole number of days")
		}
		c.RetentionDays = n
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return c, errors.New("set both TLS_CERT_FILE and TLS_KEY_FILE, or neither")
	}
	return c, nil
}

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("vigil-ingest", version.String())
		return
	}

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		log.Error("invalid configuration", "err", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, cfg, log); err != nil {
		log.Error("ingest failed", "err", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, cfg config, log *slog.Logger) error {
	var st store.Store
	if cfg.DatabaseURL == "" {
		log.Warn("DATABASE_URL not set; storing events in memory only")
		st = store.NewMemory()
	} else {
		connectCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		pg, err := connectWithRetry(connectCtx, cfg.DatabaseURL, log)
		cancel()
		if err != nil {
			return err
		}
		st = pg
		if cfg.RetentionDays > 0 {
			go enforceRetention(ctx, pg, cfg.RetentionDays, log)
		}
	}
	defer st.Close()

	if cfg.AllowNoAuth && len(cfg.APIKeys) == 0 {
		log.Warn("running WITHOUT authentication; anyone who can reach this port can read and write events")
	}

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           (&api.Server{Store: st, APIKeys: cfg.APIKeys, Log: log}).Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	errc := make(chan error, 1)
	go func() {
		log.Info("ingest listening", "addr", cfg.Addr, "tls", cfg.TLSCert != "", "version", version.Version)
		if cfg.TLSCert != "" {
			errc <- srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()

	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}

// connectWithRetry waits for the database, which may still be starting (for
// example under Docker Compose).
func connectWithRetry(ctx context.Context, url string, log *slog.Logger) (*store.Postgres, error) {
	for {
		pg, err := store.OpenPostgres(ctx, url)
		if err == nil {
			log.Info("connected to PostgreSQL")
			return pg, nil
		}
		log.Warn("waiting for PostgreSQL", "err", err)
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("connect to PostgreSQL: %w", err)
		case <-time.After(2 * time.Second):
		}
	}
}

func enforceRetention(ctx context.Context, pg *store.Postgres, days int, log *slog.Logger) {
	for {
		cutoff := time.Now().UTC().AddDate(0, 0, -days)
		dropped, err := pg.DropBefore(ctx, cutoff)
		if err != nil {
			log.Error("retention failed", "err", err)
		} else if len(dropped) > 0 {
			log.Info("retention dropped old partitions", "partitions", dropped)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(6 * time.Hour):
		}
	}
}
