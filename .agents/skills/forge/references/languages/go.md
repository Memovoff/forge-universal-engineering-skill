# Go project checks

Inspect `go.mod`, `go.sum`, toolchain, Makefile, and CI.

Possible checks:
- `go test ./...`
- `go vet ./...`
- `gofmt -w` only when formatting edits are intended; otherwise use `gofmt -d`
- `govulncheck ./...` if installed

Security review:
- Check context cancellation and request timeouts.
- Bound goroutines, queues, and request sizes.
- Avoid command injection; use `exec.Command` with fixed executable and separated args.
- Review path traversal, SSRF, TLS verification, race conditions, and error handling.
- Run race tests where concurrency is material and environment supports them.
