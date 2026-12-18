# audit-sentinel

[![CI](https://github.com/SmurfCat1234/audit-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/SmurfCat1234/audit-sentinel/actions/workflows/ci.yml)

A small Go service that reads security audit logs and flags suspicious activity.

**In plain terms:** every company system keeps a log of who logged in, from where, whether it worked, and who changed whose permissions. Nobody can read millions of those lines by hand. audit-sentinel reads them as they arrive and points out the few that look like an attack.

![audit-sentinel catching an attack in the sample log](docs/demo.svg)

## What it caught in the sample log

The bundled [`testdata/sample.ndjson`](testdata/sample.ndjson) has 14 lines: normal activity from `alice` and `carol`, two broken lines, and one attack on `bob`. The tool flags only the attack, step by step:

```mermaid
flowchart LR
    A["5 wrong passwords for bob<br/>from 192.0.2.44<br/>in 80 seconds"] -->|"brute_force · HIGH"| B["6th try works:<br/>bob logs in from<br/>that new IP"]
    B -->|"new_ip · MEDIUM"| C["bob gives himself<br/>the admin role"]
    C -->|"privilege_escalation · HIGH"| D(("account<br/>taken over"))
    style D fill:#ffe0e0,stroke:#d33,color:#000
```

Each alert on its own could be innocent (a forgotten password, a new laptop). Seen together, in order, they read as an account takeover, which is why the rules keep state per user instead of looking at lines one by one. Meanwhile `carol` also became admin, but an existing admin (`root`) granted it, so that is not flagged.

## Detection rules

| Rule | Severity | Fires when |
|---|---|---|
| `brute_force` | high | One user has N failed logins within a time window (default 5 in 5 minutes). The count restarts after each alert, so one attack burst gives one alert. |
| `new_ip` | medium | A user logs in successfully from an IP they have never logged in from. A user's first login only sets the baseline. |
| `privilege_escalation` | high / medium | The `admin` role is granted by someone who is not a known admin. Granting it to yourself is `high`; granting it to someone else is `medium`. Grants by existing admins are normal. |

The raw output is one JSON alert per line, so another tool (a dashboard, a pager, a SIEM) can consume it directly. Lines that can't be used are reported on stderr and skipped:

```console
$ go run ./cmd/audit-sentinel -in testdata/sample.ndjson -admins root
skipped line 9: invalid character 'h' in literal true (expecting 'r')
skipped line 10: missing user
{"time":"2026-12-10T09:11:20Z","rule":"brute_force","severity":"high","user":"bob","message":"5 failed logins within 5m0s (last from 192.0.2.44)"}
{"time":"2026-12-10T09:11:40Z","rule":"new_ip","severity":"medium","user":"bob","message":"successful login from new IP 192.0.2.44"}
{"time":"2026-12-10T09:15:00Z","rule":"privilege_escalation","severity":"high","user":"bob","message":"user granted admin to themselves"}
12 events, 3 alerts, 2 bad lines
```

## Event format

One JSON object per line. `time`, `type` and `user` are required; unknown fields are ignored, and invalid lines are reported and skipped without stopping the stream.

```json
{"time":"2026-12-10T09:10:00Z","type":"login","user":"bob","ip":"192.0.2.44","success":false}
{"time":"2026-12-10T09:15:00Z","type":"role_change","user":"bob","actor":"bob","role":"admin"}
```

## Usage

```sh
# File or stdin
go run ./cmd/audit-sentinel -in events.ndjson
cat events.ndjson | go run ./cmd/audit-sentinel

# HTTP service
go run ./cmd/audit-sentinel -serve :8080 -admins root,security-bot
curl --data-binary @testdata/sample.ndjson localhost:8080/v1/events
curl localhost:8080/healthz
```

| Flag | Default | Meaning |
|---|---|---|
| `-in` | `-` (stdin) | Input file |
| `-serve` | (off) | Listen address; enables HTTP mode |
| `-threshold` | `5` | Failed logins that trigger `brute_force` |
| `-window` | `5m` | Window for `brute_force` |
| `-admins` | (none) | Comma-separated accounts that are already admins |

In HTTP mode all requests share one detection engine, so failed-login counts and known IPs carry across requests. Responses include `X-Events` and `X-Bad-Lines` headers. Request bodies are capped at 10 MB, and the server shuts down gracefully on Ctrl+C / SIGTERM.

## Design

```
reader goroutine ──events chan──▶ detector goroutine ──alerts chan──▶ writer
 (parse + validate)               (Engine: rules in order)           (NDJSON out)
```

- **Three stages joined by buffered channels** (`internal/pipeline`), so parsing, detection and output overlap. Event order is preserved because the rules are stateful.
- **Cancellation**: a canceled context or a failed write stops every stage; no goroutine is left blocked.
- **Rules behind one interface** (`internal/detect`): adding a rule means implementing `Name()` and `Check(event) []Alert` and registering it in the engine.
- **Engine is mutex-guarded**, so concurrent HTTP requests are safe.

## Development

```sh
go test ./...          # unit, pipeline and HTTP tests
go test -race ./...    # needs cgo (runs in CI on Linux)
go vet ./...
docker build -t audit-sentinel .
```

CI (GitHub Actions) runs `gofmt`, `go vet` and `go test -race` on every push and pull request.
