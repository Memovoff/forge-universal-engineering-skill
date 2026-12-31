# Go project checks

Inspect `go.mod`, `go.sum`, toolchain, Makefile, and CI.

Forge helper behavior:
- `go test ./...` is planned for all profiles when the `go` toolchain is installed; missing toolchain is `UNAVAILABLE`.
- Standard/Full/Critical add `go vet ./...`.
- Full/Critical add `govulncheck ./...` when installed (network may be used); missing tool or disabled network is recorded as `UNAVAILABLE`/`SKIPPED`.
- Go commands may access the module cache/network depending on environment. Forge never runs `go get` or downloads modules explicitly and does not run `go build` (which could write binaries into the project).

Possible checks additionally:
- `gofmt -d` (use `-w` only when formatting edits are intended)
- race detector tests (`go test -race ./...`) where concurrency is material and environment supports it
- configured linters (golangci-lint) when the project defines them

Security review:
- Check context cancellation, request timeouts, and bounded bodies/queues/goroutines.
- Avoid command injection; use `exec.Command` with a fixed executable and separated arguments (avoid `sh -c`).
- Review path traversal (`filepath.Clean`, base-dir containment), SSRF, TLS verification, race conditions, and error handling.
- Review `html/template` vs `text/template` usage and output encoding.
- Review authentication/authorization middleware and tenant scoping.
