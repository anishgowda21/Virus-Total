package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"time"
)

const (
	exitOK       = 0
	exitError    = 1  // at least one file could not be scanned
	exitDetected = 2  // at least one file has malicious detections
	exitUsage    = 64 // bad invocation or missing key
)

func main() { os.Exit(run()) }

func run() int {
	upload := flag.Bool("upload", false,
		"upload files VirusTotal does not know yet (they become visible to other VirusTotal users)")
	interval := flag.Duration("interval", 15*time.Second,
		"minimum time between API requests (free tier allows about 4 per minute)")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: virus_total [flags] <file> [file...]")
		flag.PrintDefaults()
	}
	flag.Parse()

	paths := flag.Args()
	if len(paths) == 0 {
		flag.Usage()
		return exitUsage
	}

	token := os.Getenv("VIRUS_TOTAL_API_TOKEN")
	if token == "" {
		fmt.Fprintln(os.Stderr, "error:", ErrNoToken)
		return exitUsage
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	client := NewClient(token, *interval)
	failed, detected := false, false

	for i, path := range paths {
		if i > 0 {
			fmt.Println()
		}
		report, err := scanFile(ctx, client, path, *upload)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			failed = true
			if ctx.Err() != nil {
				fmt.Fprintln(os.Stderr, "interrupted")
				break
			}
			if IsAuthError(err) {
				break // a bad key will fail every remaining file too
			}
			continue
		}
		report.Print(os.Stdout)
		if report.Stats.Malicious > 0 {
			detected = true
		}
	}

	switch {
	case detected:
		return exitDetected
	case failed:
		return exitError
	}
	return exitOK
}
