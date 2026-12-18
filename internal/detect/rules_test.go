package detect

import (
	"testing"
	"time"

	"github.com/SmurfCat1234/audit-sentinel/internal/event"
)

var t0 = time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

func login(user, ip string, ok bool, at time.Duration) event.Event {
	return event.Event{Time: t0.Add(at), Type: event.TypeLogin, User: user, IP: ip, Success: ok}
}

func grant(user, actor string, at time.Duration) event.Event {
	return event.Event{Time: t0.Add(at), Type: event.TypeRoleChange, User: user, Actor: actor, Role: "admin"}
}

// feed runs events through r and returns how many alerts each one raised.
func feed(r Rule, events ...event.Event) []int {
	counts := make([]int, len(events))
	for i, e := range events {
		counts[i] = len(r.Check(e))
	}
	return counts
}

func equal(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestBruteForce(t *testing.T) {
	tests := []struct {
		name   string
		events []event.Event
		want   []int
	}{
		{
			name: "alerts on the third failure in the window",
			events: []event.Event{
				login("bob", "x", false, 0),
				login("bob", "x", false, 10*time.Second),
				login("bob", "x", false, 20*time.Second),
			},
			want: []int{0, 0, 1},
		},
		{
			name: "failures outside the window do not count",
			events: []event.Event{
				login("bob", "x", false, 0),
				login("bob", "x", false, 10*time.Second),
				login("bob", "x", false, 2*time.Minute),
			},
			want: []int{0, 0, 0},
		},
		{
			name: "successful logins are not failures",
			events: []event.Event{
				login("bob", "x", false, 0),
				login("bob", "x", true, 1*time.Second),
				login("bob", "x", false, 2*time.Second),
			},
			want: []int{0, 0, 0},
		},
		{
			name: "users are counted separately",
			events: []event.Event{
				login("bob", "x", false, 0),
				login("eve", "x", false, 1*time.Second),
				login("bob", "x", false, 2*time.Second),
			},
			want: []int{0, 0, 0},
		},
		{
			name: "count restarts after an alert",
			events: []event.Event{
				login("bob", "x", false, 0),
				login("bob", "x", false, 1*time.Second),
				login("bob", "x", false, 2*time.Second),
				login("bob", "x", false, 3*time.Second),
				login("bob", "x", false, 4*time.Second),
				login("bob", "x", false, 5*time.Second),
			},
			want: []int{0, 0, 1, 0, 0, 1},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := feed(NewBruteForce(3, time.Minute), tc.events...)
			if !equal(got, tc.want) {
				t.Fatalf("alerts per event = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestNewIP(t *testing.T) {
	got := feed(NewNewIP(),
		login("alice", "1.1.1.1", true, 0),              // baseline, no alert
		login("alice", "1.1.1.1", true, time.Minute),    // known IP
		login("alice", "2.2.2.2", false, 2*time.Minute), // failed login ignored
		login("alice", "2.2.2.2", true, 3*time.Minute),  // new IP
		login("alice", "2.2.2.2", true, 4*time.Minute),  // now known
		login("alice", "", true, 5*time.Minute),         // no IP recorded
	)
	want := []int{0, 0, 0, 1, 0, 0}
	if !equal(got, want) {
		t.Fatalf("alerts per event = %v, want %v", got, want)
	}
}

func TestPrivilegeEscalation(t *testing.T) {
	tests := []struct {
		name     string
		event    event.Event
		severity Severity // empty means no alert
	}{
		{"self grant", grant("bob", "bob", 0), High},
		{"self grant with no actor field", grant("bob", "", 0), High},
		{"grant by non-admin", grant("carol", "bob", 0), Medium},
		{"grant by known admin", grant("carol", "root", 0), ""},
		{"non-admin role ignored", event.Event{Time: t0, Type: event.TypeRoleChange, User: "bob", Actor: "bob", Role: "viewer"}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			alerts := NewPrivilegeEscalation([]string{"root"}).Check(tc.event)
			switch {
			case tc.severity == "" && len(alerts) != 0:
				t.Fatalf("expected no alert, got %+v", alerts)
			case tc.severity != "" && (len(alerts) != 1 || alerts[0].Severity != tc.severity):
				t.Fatalf("expected one %s alert, got %+v", tc.severity, alerts)
			}
		})
	}
}

func TestPrivilegeEscalationRemembersNewAdmins(t *testing.T) {
	r := NewPrivilegeEscalation([]string{"root"})
	got := feed(r,
		grant("carol", "root", 0),           // root makes carol admin
		grant("dave", "carol", time.Minute), // carol is now trusted
	)
	if !equal(got, []int{0, 0}) {
		t.Fatalf("alerts per event = %v, want [0 0]", got)
	}
}

func TestEngineRunsAllRules(t *testing.T) {
	en := NewEngine(NewBruteForce(1, time.Minute), NewPrivilegeEscalation(nil))
	if n := len(en.Process(login("bob", "x", false, 0))); n != 1 {
		t.Fatalf("login failure: %d alerts, want 1", n)
	}
	if n := len(en.Process(grant("bob", "bob", 0))); n != 1 {
		t.Fatalf("self grant: %d alerts, want 1", n)
	}
}
