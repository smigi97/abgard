# Contributing

Thanks for helping. abgard is security software: the bar for changes is a test that
shows the change does what it says and does not weaken a control.

## Setup

- Go 1.26 or newer (CI also tests the newest release).
- Docker, for integration and end-to-end tests.
- `go install honnef.co/go/tools/cmd/staticcheck@latest golang.org/x/vuln/cmd/govulncheck@latest`

## Checks (all must pass)

```bash
gofmt -l .                      # no output
go vet ./...
staticcheck ./...
govulncheck ./...
go test ./...

# real Postgres and Redis
docker compose -f deploy/test/compose.yml up -d --wait
ABGARD_TEST_PG_DSN='postgres://abgard:abgard-test@127.0.0.1:55432/abgard_test?sslmode=disable' \
ABGARD_TEST_REDIS_ADDR=127.0.0.1:56379 go test -tags integration ./...

# full stack with real nginx
sh deploy/compose/gen-secrets.sh
docker compose -f deploy/compose/compose.yml -f test/e2e/compose.e2e.yml up -d --build --wait
go test -tags e2e -count=1 ./test/e2e/

# Laravel SDK
cd sdk/laravel && composer install && vendor/bin/phpunit
```

## Rules

- **No new dependency without discussion.** Open an issue first with the module path,
  publisher, age, usage and repository. The standard library is preferred.
- **Never weaken a test or a control to make something pass.** If a requirement looks
  wrong, open an issue.
- Security-relevant behaviour needs a test that tries to break it (see
  `internal/app/security_test.go` for the style).
- Non-obvious choices get an ADR in `docs/adr/`.
- No real thresholds in examples or tests; numbers there are illustrations.
- Keep the core (`internal/core`, `internal/engine`) free of anything app-specific.
- New adapters (sources, stores, enforcers, notifiers) implement the interfaces in
  `internal/core/interfaces.go` and register by name; no core changes.

## Pull requests

Small, focused PRs with a description of what changed and how it was tested. Update
`CHANGELOG.md` under "Unreleased".
