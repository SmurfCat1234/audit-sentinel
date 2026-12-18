package detect

import (
	"fmt"
	"time"

	"github.com/SmurfCat1234/audit-sentinel/internal/event"
)

// BruteForce raises an alert when one user has Threshold or more failed
// logins within Window. After alerting, the user's count starts over so a
// long attack produces one alert per burst instead of one per attempt.
type BruteForce struct {
	Threshold int
	Window    time.Duration
	failures  map[string][]time.Time
}

// NewBruteForce returns a BruteForce rule.
func NewBruteForce(threshold int, window time.Duration) *BruteForce {
	return &BruteForce{Threshold: threshold, Window: window, failures: map[string][]time.Time{}}
}

func (b *BruteForce) Name() string { return "brute_force" }

func (b *BruteForce) Check(e event.Event) []Alert {
	if e.Type != event.TypeLogin || e.Success {
		return nil
	}
	cutoff := e.Time.Add(-b.Window)
	recent := []time.Time{e.Time}
	for _, t := range b.failures[e.User] {
		if !t.Before(cutoff) {
			recent = append(recent, t)
		}
	}
	if len(recent) < b.Threshold {
		b.failures[e.User] = recent
		return nil
	}
	delete(b.failures, e.User)
	return []Alert{{
		Time:     e.Time,
		Rule:     b.Name(),
		Severity: High,
		User:     e.User,
		Message:  fmt.Sprintf("%d failed logins within %s (last from %s)", len(recent), b.Window, orUnknown(e.IP)),
	}}
}

// NewIP raises an alert when a user logs in successfully from an IP address
// they have never logged in from before. A user's first successful login only
// sets their baseline, so new accounts do not alert.
type NewIP struct {
	seen map[string]map[string]bool
}

// NewNewIP returns a NewIP rule.
func NewNewIP() *NewIP {
	return &NewIP{seen: map[string]map[string]bool{}}
}

func (n *NewIP) Name() string { return "new_ip" }

func (n *NewIP) Check(e event.Event) []Alert {
	if e.Type != event.TypeLogin || !e.Success || e.IP == "" {
		return nil
	}
	ips, known := n.seen[e.User]
	if !known {
		n.seen[e.User] = map[string]bool{e.IP: true}
		return nil
	}
	if ips[e.IP] {
		return nil
	}
	ips[e.IP] = true
	return []Alert{{
		Time:     e.Time,
		Rule:     n.Name(),
		Severity: Medium,
		User:     e.User,
		Message:  fmt.Sprintf("successful login from new IP %s", e.IP),
	}}
}

// PrivilegeEscalation watches grants of the admin role. A grant made by an
// existing admin is normal. A grant by anyone else is suspicious, and a user
// granting admin to themselves is the most suspicious case.
type PrivilegeEscalation struct {
	admins map[string]bool
}

// NewPrivilegeEscalation returns the rule, seeded with accounts that are
// already admins.
func NewPrivilegeEscalation(knownAdmins []string) *PrivilegeEscalation {
	p := &PrivilegeEscalation{admins: map[string]bool{}}
	for _, a := range knownAdmins {
		if a != "" {
			p.admins[a] = true
		}
	}
	return p
}

func (p *PrivilegeEscalation) Name() string { return "privilege_escalation" }

func (p *PrivilegeEscalation) Check(e event.Event) []Alert {
	if e.Type != event.TypeRoleChange || e.Role != "admin" {
		return nil
	}
	actor := e.Actor
	if actor == "" {
		actor = e.User
	}
	var out []Alert
	if !p.admins[actor] {
		a := Alert{Time: e.Time, Rule: p.Name(), User: e.User}
		if actor == e.User {
			a.Severity = High
			a.Message = "user granted admin to themselves"
		} else {
			a.Severity = Medium
			a.Message = fmt.Sprintf("admin granted by non-admin %s", actor)
		}
		out = append(out, a)
	}
	// Record the grant either way: the account now has admin rights.
	p.admins[e.User] = true
	return out
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown IP"
	}
	return s
}
