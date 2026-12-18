// Package detect turns audit events into security alerts using stateful rules.
package detect

import (
	"sync"
	"time"

	"github.com/SmurfCat1234/audit-sentinel/internal/event"
)

// Severity ranks how urgently an alert needs a human.
type Severity string

const (
	Low    Severity = "low"
	Medium Severity = "medium"
	High   Severity = "high"
)

// Alert is one finding produced by a rule.
type Alert struct {
	Time     time.Time `json:"time"`
	Rule     string    `json:"rule"`
	Severity Severity  `json:"severity"`
	User     string    `json:"user"`
	Message  string    `json:"message"`
}

// Rule inspects events one at a time and may keep state between calls.
// Rules are not safe for concurrent use; Engine serializes access.
type Rule interface {
	Name() string
	Check(e event.Event) []Alert
}

// Engine runs every rule against each event. It is safe for concurrent use,
// so one Engine can back several HTTP requests at once.
type Engine struct {
	mu    sync.Mutex
	rules []Rule
}

// NewEngine returns an Engine that applies rules in the given order.
func NewEngine(rules ...Rule) *Engine {
	return &Engine{rules: rules}
}

// Process returns the alerts raised by e, if any.
func (en *Engine) Process(e event.Event) []Alert {
	en.mu.Lock()
	defer en.mu.Unlock()
	var out []Alert
	for _, r := range en.rules {
		out = append(out, r.Check(e)...)
	}
	return out
}
