package main

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testServer(t *testing.T) *httptest.Server {
	cfg := config{threshold: 2, window: time.Minute, admins: "root"}
	srv := httptest.NewServer(newHandler(newEngine(cfg), slog.New(slog.NewTextHandler(io.Discard, nil))))
	t.Cleanup(srv.Close)
	return srv
}

func post(t *testing.T, url, body string) (*http.Response, string) {
	resp, err := http.Post(url+"/v1/events", "application/x-ndjson", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestHealthz(t *testing.T) {
	srv := testServer(t)
	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}

// State is shared across requests: two failures sent in separate requests
// still add up to one brute_force alert.
func TestStateCarriesAcrossRequests(t *testing.T) {
	srv := testServer(t)
	fail := func(sec int) string {
		return fmt.Sprintf(`{"time":"2026-12-10T09:00:%02dZ","type":"login","user":"bob","success":false}`+"\n", sec)
	}

	resp, body := post(t, srv.URL, fail(0)+"garbage\n")
	if resp.StatusCode != http.StatusOK || body != "" {
		t.Fatalf("first request: status %d, body %q", resp.StatusCode, body)
	}
	if got := resp.Header.Get("X-Bad-Lines"); got != "1" {
		t.Fatalf("X-Bad-Lines = %q, want 1", got)
	}

	resp, body = post(t, srv.URL, fail(1))
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"rule":"brute_force"`) {
		t.Fatalf("second request: status %d, body %q", resp.StatusCode, body)
	}
}

func TestWrongMethod(t *testing.T) {
	srv := testServer(t)
	resp, err := http.Get(srv.URL + "/v1/events")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", resp.StatusCode)
	}
}

func TestBodyTooLarge(t *testing.T) {
	srv := testServer(t)
	big := strings.Repeat(`{"time":"2026-12-10T09:00:00Z","type":"x","user":"a"}`+"\n", maxBody/50)
	resp, _ := post(t, srv.URL, big)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", resp.StatusCode)
	}
}
