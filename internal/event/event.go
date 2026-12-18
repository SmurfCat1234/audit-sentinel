// Package event defines the audit event format and a streaming NDJSON reader.
package event

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// Event types understood by the detection rules. Other types are accepted
// and passed through, so new log sources do not break ingestion.
const (
	TypeLogin      = "login"
	TypeRoleChange = "role_change"
)

// Event is one audit log record.
type Event struct {
	Time    time.Time `json:"time"`
	Type    string    `json:"type"`
	User    string    `json:"user"`
	IP      string    `json:"ip,omitempty"`
	Success bool      `json:"success,omitempty"`
	Actor   string    `json:"actor,omitempty"` // who performed a role change
	Role    string    `json:"role,omitempty"`  // role granted by a role change
}

// Validate reports whether the fields every rule relies on are present.
func (e Event) Validate() error {
	switch {
	case e.Time.IsZero():
		return errors.New("missing time")
	case e.Type == "":
		return errors.New("missing type")
	case e.User == "":
		return errors.New("missing user")
	}
	return nil
}

// ParseError describes an input line that could not be used.
type ParseError struct {
	Line int
	Err  error
}

func (p *ParseError) Error() string { return fmt.Sprintf("line %d: %v", p.Line, p.Err) }
func (p *ParseError) Unwrap() error { return p.Err }

// MaxLineBytes is the longest input line Scan accepts.
const MaxLineBytes = 1 << 20

// Scan reads newline-delimited JSON events from r and calls fn for each valid
// one, in input order. Blank lines are skipped. Lines that are not valid JSON
// or fail Validate are reported to onErr (which may be nil) and skipped, so one
// bad record never stops a stream. Scan stops early if fn returns an error.
func Scan(r io.Reader, fn func(Event) error, onErr func(*ParseError)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), MaxLineBytes)
	line := 0
	for sc.Scan() {
		line++
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 {
			continue
		}
		var e Event
		err := json.Unmarshal(b, &e)
		if err == nil {
			err = e.Validate()
		}
		if err != nil {
			if onErr != nil {
				onErr(&ParseError{Line: line, Err: err})
			}
			continue
		}
		if err := fn(e); err != nil {
			return err
		}
	}
	return sc.Err()
}
