package event

import (
	"errors"
	"strings"
	"testing"
)

func TestScan(t *testing.T) {
	input := strings.Join([]string{
		`{"time":"2026-12-10T09:00:00Z","type":"login","user":"alice","ip":"203.0.113.10","success":true}`,
		``,
		`not json`,
		`{"time":"2026-12-10T09:01:00Z","type":"login","ip":"203.0.113.10"}`,
		`{"type":"login","user":"bob"}`,
		`{"time":"2026-12-10T09:02:00Z","type":"custom","user":"bob","extra_field":42}`,
	}, "\n")

	var got []Event
	var badLines []int
	err := Scan(strings.NewReader(input),
		func(e Event) error { got = append(got, e); return nil },
		func(pe *ParseError) { badLines = append(badLines, pe.Line) })
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	if len(got) != 2 {
		t.Fatalf("got %d events, want 2", len(got))
	}
	if got[0].User != "alice" || !got[0].Success || got[0].IP != "203.0.113.10" {
		t.Errorf("first event decoded wrong: %+v", got[0])
	}
	if got[1].Type != "custom" {
		t.Errorf("unknown fields should be ignored, got %+v", got[1])
	}
	want := []int{3, 4, 5}
	if len(badLines) != len(want) {
		t.Fatalf("bad lines = %v, want %v", badLines, want)
	}
	for i := range want {
		if badLines[i] != want[i] {
			t.Fatalf("bad lines = %v, want %v", badLines, want)
		}
	}
}

func TestScanStopsWhenCallbackFails(t *testing.T) {
	input := `{"time":"2026-12-10T09:00:00Z","type":"login","user":"a"}
{"time":"2026-12-10T09:00:01Z","type":"login","user":"b"}`
	stop := errors.New("stop")
	calls := 0
	err := Scan(strings.NewReader(input), func(Event) error { calls++; return stop }, nil)
	if !errors.Is(err, stop) {
		t.Fatalf("err = %v, want %v", err, stop)
	}
	if calls != 1 {
		t.Fatalf("callback ran %d times, want 1", calls)
	}
}

func TestScanRejectsOverlongLine(t *testing.T) {
	long := strings.Repeat("x", MaxLineBytes+1)
	err := Scan(strings.NewReader(long), func(Event) error { return nil }, nil)
	if err == nil {
		t.Fatal("expected an error for a line over MaxLineBytes")
	}
}
