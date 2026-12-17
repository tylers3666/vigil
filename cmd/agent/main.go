// Command agent is the log collector. It tails log sources on a host,
// converts records into the common event format and ships them to the
// ingest service.
//
// Status: skeleton. Inputs and shipping are built in step 2 of the roadmap.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"

	"github.com/tylers3666/vigil/internal/version"
)

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("vigil-agent", version.String())
		return
	}

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	log.Info("agent starting", "version", version.Version)
	log.Warn("no inputs implemented yet; exiting")
}
