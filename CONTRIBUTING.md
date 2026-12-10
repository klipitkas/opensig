# Contributing to opensig

Thank you for your interest in contributing to `opensig`!

## Development Setup

Requirements:
- Go **1.26+**
- Optional: [`everystate`](https://github.com/mattzcarey/everystate) for TLA+ formal verification

### Running the Local Interactive Demo
```bash
go run -tags demo ./cmd/opensig serve --addr :8080 --demo
```
Open `http://localhost:8080` to test signing, validation, extension, and tamper detection locally.

## Testing & Verification Checklist

Before opening a pull request, please ensure all of the following pass:

```bash
# 1. Production build vet & race tests
go vet ./...
go test -race -v ./...

# 2. Demo build vet & race tests
go vet -tags demo ./...
go test -tags demo -race -v ./...

# 3. Formal TLA+ verification (if modifying lifecycle or concurrency logic)
everystate specs/PAdESLifecycle.tla
everystate specs/SigningConcurrency.tla
```

## Guidelines
- Prefer Go standard library packages for all cryptographic and ASN.1 operations.
- Keep demo-only code strictly behind `//go:build demo`.
- Add regression tests for every bug fix, especially PDF parsing/validation edge cases and security issues.
- All contributions are licensed under the [Apache License 2.0](LICENSE).
