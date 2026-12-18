# audit-sentinel

A small Go service that reads security audit logs and flags suspicious activity.

It takes newline-delimited JSON (NDJSON) events from a file, stdin or HTTP, runs them through stateful detection rules, and writes alerts as NDJSON. It has no dependencies outside the Go standard library.

## Detection rules

| Rule | Severity | Fires when |
|---|---|---|
| `brute_force` | high | One user has N failed logins within a time window (default 5 in 5 minutes). The count restarts after each alert, so one attack burst gives one alert. |
| `new_ip` | medium | A user logs in successfully from an IP they have never logged in from. A user's first login only sets the baseline. |
| `privilege_escalation` | high / medium | The `admin` role is granted by someone who is not a known admin. Granting it to yourself is `high`; granting it to someone else is `medium`. Grants by existing admins are normal. |

Running the bundled sample shows all three rules catching one attack chain: a password-guessing burst on `bob`, a successful login from the attacker's IP, then `bob` granting himself admin.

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
