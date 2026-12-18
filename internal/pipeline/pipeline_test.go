package pipeline

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/SmurfCat1234/audit-sentinel/internal/detect"
)

func engine() *detect.Engine {
	return detect.NewEngine(
		detect.NewBruteForce(5, 5*time.Minute),
		detect.NewNewIP(),
		detect.NewPrivilegeEscalation([]string{"root"}),
	)
}

// TestSampleAttackChain checks the full story in testdata/sample.ndjson:
// a brute-force burst, a login from the attacker's IP, then a self-grant.
func TestSampleAttackChain(t *testing.T) {
	f, err := os.Open("../../testdata/sample.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	var out strings.Builder
	st, err := Run(context.Background(), f, &out, engine(), nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if st != (Stats{Events: 12, Alerts: 3, BadLines: 2}) {
		t.Fatalf("stats = %+v", st)
	}

	var rules []string
	sc := bufio.NewScanner(strings.NewReader(out.String()))
	for sc.Scan() {
		var a detect.Alert
		if err := json.Unmarshal(sc.Bytes(), &a); err != nil {
			t.Fatalf("output line is not an alert: %q", sc.Text())
		}
		if a.User != "bob" {
			t.Errorf("alert for %q, want bob", a.User)
		}
		rules = append(rules, a.Rule)
	}
	want := "brute_force,new_ip,privilege_escalation"
	if got := strings.Join(rules, ","); got != want {
		t.Fatalf("rules in order = %s, want %s", got, want)
	}
}

type failingWriter struct{ n int }

func (w *failingWriter) Write(p []byte) (int, error) {
	if w.n == 0 {
		return 0, errors.New("disk full")
	}
	w.n--
	return len(p), nil
}

func manyFailures(n int) io.Reader {
	var b strings.Builder
	start := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, `{"time":%q,"type":"login","user":"u%d","success":false}`+"\n",
			start.Add(time.Duration(i)*time.Second).Format(time.RFC3339), i)
	}
	return strings.NewReader(b.String())
}

func TestWriteErrorStopsRun(t *testing.T) {
	en := detect.NewEngine(detect.NewBruteForce(1, time.Minute)) // every failure alerts
	_, err := Run(context.Background(), manyFailures(10_000), &failingWriter{n: 3}, en, nil)
	if err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("err = %v, want the write error", err)
	}
}

func TestCanceledContextStopsRun(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	en := detect.NewEngine(detect.NewBruteForce(1, time.Minute))
	_, err := Run(ctx, manyFailures(10_000), io.Discard, en, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}
