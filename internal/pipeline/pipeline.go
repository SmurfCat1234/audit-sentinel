// Package pipeline connects reading, detection and output as concurrent stages.
package pipeline

import (
	"context"
	"encoding/json"
	"io"

	"github.com/SmurfCat1234/audit-sentinel/internal/detect"
	"github.com/SmurfCat1234/audit-sentinel/internal/event"
)

// Stats summarizes one run.
type Stats struct {
	Events   int `json:"events"`
	Alerts   int `json:"alerts"`
	BadLines int `json:"bad_lines"`
}

// Run reads NDJSON events from r, passes them through en, and writes each
// alert to w as one JSON line.
//
// Reading, detection and writing run as three stages joined by buffered
// channels, so a slow writer does not stall parsing and vice versa. Event
// order is preserved, which the stateful rules rely on. Canceling ctx, or a
// failed write, stops all stages. onBadLine (optional) is called from the
// reading goroutine for every skipped input line.
func Run(ctx context.Context, r io.Reader, w io.Writer, en *detect.Engine, onBadLine func(error)) (Stats, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	events := make(chan event.Event, 256)
	alerts := make(chan detect.Alert, 256)

	// Each counter is written by exactly one goroutine and read only after
	// that goroutine has finished, so no locking is needed.
	var badLines, eventCount int

	readDone := make(chan error, 1)
	go func() {
		defer close(events)
		readDone <- event.Scan(r,
			func(e event.Event) error {
				select {
				case events <- e:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			},
			func(pe *event.ParseError) {
				badLines++
				if onBadLine != nil {
					onBadLine(pe)
				}
			})
	}()

	go func() {
		defer close(alerts)
		for e := range events {
			eventCount++
			for _, a := range en.Process(e) {
				select {
				case alerts <- a:
				case <-ctx.Done():
					return
				}
			}
		}
	}()

	var st Stats
	var writeErr error
	enc := json.NewEncoder(w)
	for a := range alerts {
		if writeErr != nil {
			continue // keep draining so the detector can exit
		}
		if err := enc.Encode(a); err != nil {
			writeErr = err
			cancel()
			continue
		}
		st.Alerts++
	}

	readErr := <-readDone
	st.Events, st.BadLines = eventCount, badLines
	if writeErr != nil {
		return st, writeErr
	}
	return st, readErr
}
