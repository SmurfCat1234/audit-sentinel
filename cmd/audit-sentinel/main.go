// Command audit-sentinel reads audit events and prints security alerts.
//
// File or stdin mode:
//
//	audit-sentinel -in testdata/sample.ndjson
//	cat events.ndjson | audit-sentinel
//
// HTTP mode:
//
//	audit-sentinel -serve :8080
//	curl --data-binary @testdata/sample.ndjson localhost:8080/v1/events
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/SmurfCat1234/audit-sentinel/internal/detect"
	"github.com/SmurfCat1234/audit-sentinel/internal/pipeline"
)

type config struct {
	in        string
	serve     string
	threshold int
	window    time.Duration
	admins    string
}

func main() {
	var cfg config
	flag.StringVar(&cfg.in, "in", "-", "input NDJSON file, or - for stdin")
	flag.StringVar(&cfg.serve, "serve", "", "listen address for HTTP mode, e.g. :8080")
	flag.IntVar(&cfg.threshold, "threshold", 5, "failed logins that trigger brute_force")
	flag.DurationVar(&cfg.window, "window", 5*time.Minute, "time window for brute_force")
	flag.StringVar(&cfg.admins, "admins", "", "comma-separated accounts that are already admins")
	flag.Parse()

	if cfg.threshold < 1 || cfg.window <= 0 {
		fmt.Fprintln(os.Stderr, "threshold must be >= 1 and window > 0")
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	if cfg.serve != "" {
		err = serve(ctx, cfg)
	} else {
		err = runOnce(ctx, cfg)
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func newEngine(cfg config) *detect.Engine {
	return detect.NewEngine(
		detect.NewBruteForce(cfg.threshold, cfg.window),
		detect.NewNewIP(),
		detect.NewPrivilegeEscalation(strings.Split(cfg.admins, ",")),
	)
}

func runOnce(ctx context.Context, cfg config) error {
	var r io.Reader = os.Stdin
	if cfg.in != "-" {
		f, err := os.Open(cfg.in)
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	st, err := pipeline.Run(ctx, r, os.Stdout, newEngine(cfg), func(e error) {
		fmt.Fprintln(os.Stderr, "skipped", e)
	})
	fmt.Fprintf(os.Stderr, "%d events, %d alerts, %d bad lines\n", st.Events, st.Alerts, st.BadLines)
	return err
}

// maxBody caps one HTTP request so a single client cannot exhaust memory.
const maxBody = 10 << 20

// newHandler serves the HTTP API. All requests share one Engine, so state
// such as failed-login counts carries across requests.
func newHandler(en *detect.Engine, log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("POST /v1/events", func(w http.ResponseWriter, r *http.Request) {
		body := http.MaxBytesReader(w, r.Body, maxBody)
		var out strings.Builder
		st, err := pipeline.Run(r.Context(), body, &out, en, nil)
		if err != nil {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			log.Error("processing request", "err", err)
			http.Error(w, "could not read events", http.StatusBadRequest)
			return
		}
		log.Info("processed", "events", st.Events, "alerts", st.Alerts, "bad_lines", st.BadLines)
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("X-Events", fmt.Sprint(st.Events))
		w.Header().Set("X-Bad-Lines", fmt.Sprint(st.BadLines))
		io.WriteString(w, out.String())
	})
	return mux
}

func serve(ctx context.Context, cfg config) error {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	srv := &http.Server{
		Addr:              cfg.serve,
		Handler:           newHandler(newEngine(cfg), log),
		ReadHeaderTimeout: 5 * time.Second,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("listening", "addr", cfg.serve)

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}
