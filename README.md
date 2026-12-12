<p align="center">
  <img src="assets/logo.svg" width="300" alt="opensig — PAdES PDF Signing">
</p>

<p align="center">
  <strong>Fast, zero-JVM PAdES (B-B / B-T / B-LT) PDF signing, extension, and validation in Go.</strong><br>
  Run it as a ~15 MB Docker REST API, single CLI binary, or Go library.
</p>

<p align="center">
  <a href="https://opensig.servd.cc"><img src="https://img.shields.io/badge/Live%20Demo-opensig.servd.cc-1d4ed8?style=flat-square" alt="Live Demo"></a>
  <img src="https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.26+">
  <img src="https://img.shields.io/badge/Docker-~15%20MB-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker ~15 MB">
  <img src="https://img.shields.io/badge/TLA%2B-everystate%20verified-0f766e?style=flat-square" alt="TLA+ Verified">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-64748b?style=flat-square" alt="Apache 2.0"></a>
</p>

<p align="center">
  <a href="https://opensig.servd.cc"><strong>Try Live Demo</strong></a> &nbsp;&middot;&nbsp;
  <a href="https://opensig.servd.cc/openapi.yaml">OpenAPI 3.1</a> &nbsp;&middot;&nbsp;
  <a href="#quick-start">Quick Start</a> &nbsp;&middot;&nbsp;
  <a href="#benchmarks">Benchmarks</a>
</p>

<p align="center">
  <a href="https://opensig.servd.cc">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/demo-preview-dark.png">
      <img src="assets/demo-preview.png" width="880" alt="opensig signing studio showing a signed design services agreement and a valid PAdES-B-LT report">
    </picture>
  </a>
</p>

---

## Features
- **PAdES-B-B, B-T, and B-LT** (ETSI EN 319 142-1): detached CMS (`ETSI.CAdES.detached`), ESS `signing-certificate-v2`, RFC 3161 timestamps, and `/DSS` + `/VRI` offline revocation.
- **Crypto:** RSA (PKCS#1 v1.5 & **RSA-PSS**) and ECDSA (P-256 / P-384) using Go stdlib.
- **Visible & Invisible Stamps:** Text and optional PNG (alpha) or JPEG images on any page.
- **2-Step External Signing:** `/v1/prepare` → sign hash in KMS/HSM/smart card → `/v1/complete`.
- **Keyless Signing (Sigstore Fulcio):** `opensig sign-keyless` mints an ephemeral X.509 cert via OIDC (GitHub/Google) and timestamps it with RFC 3161.
- **Zero-Server WebAssembly:** `cmd/opensig-wasm` + [web/wasm/index.html](web/wasm/index.html) sign and validate PDFs 100% offline in the browser.
- **Security & Interop:** PDF Shadow Attack detection, SSRF guard, native Go fuzzing, TLA+ (`everystate`), and cross-validator CI (`pdfsig` + `pyHanko`).

---

## Quick Start

### Docker (Production, ~15 MB, no demo code)
```bash
docker run -p 8080:8080 \
  -e OPENSIG_TSA_URL="http://timestamp.digicert.com" \
  ghcr.io/klipitkas/opensig:latest
```

### Local Interactive Demo
```bash
go run -tags demo ./cmd/opensig serve --addr :8080 --demo
# Open http://localhost:8080
```

### REST API
```bash
# Sign (PAdES-B-LT with visible stamp)
curl -X POST http://localhost:8080/v1/sign \
  -F file=@contract.pdf -F p12=@signer.p12 -F password=secret \
  -F level=lt -F visible=true -F x=50 -F y=95 -F width=250 -F height=90 \
  -o signed.pdf

# Validate
curl -X POST http://localhost:8080/v1/validate \
  -F file=@signed.pdf -F ca=@roots.pem | jq
```

### CLI
```bash
go build -o opensig ./cmd/opensig

./opensig sign --in contract.pdf --out signed.pdf \
  --p12 signer.p12 --pass secret --level lt --tsa http://timestamp.digicert.com \
  --visible --page 1 --x 50 --y 95 --width 250 --height 90 --reason "Approved"

./opensig extend --in signed.pdf --out signed-lt.pdf
./opensig validate --in signed-lt.pdf --ca roots.pem --json
```

### Go Library
```go
import "github.com/klipitkas/opensig/pkg/pades"

creds, _ := pades.LoadPKCS12(p12Bytes, "secret")

err := pades.SignToWriter(ctx, pdfBytes, outWriter, pades.SignOptions{
    Level:       pades.LevelT,
    Signer:      creds.Signer,
    Certificate: creds.Certificate,
    Chain:       creds.Chain,
    UseRSAPSS:   true,
    TSA:         &pades.TSAConfig{URL: "http://timestamp.digicert.com"},
    Visible:     &pades.VisibleOptions{Page: 1, X: 50, Y: 95, Width: 250, Height: 90},
})

report, err := pades.Validate(ctx, signedBytes, pades.ValidateOptions{
    TrustRoots:      rootPool,
    CheckRevocation: true,
})
```

---

## Benchmarks

Measured on an 8-core Apple M1 Pro (`go test -run=^$ -bench=. -benchmem ./pkg/pades`):

| Operation | Latency | Throughput | Working Memory |
|---|---|---|---|
| **Sign B-B (1p, ECDSA P-256)** | 56 µs | ~26,400/s (8 cores) | 27 KB |
| **Sign B-B (1p, RSA-2048 / PSS)** | 1.1–1.2 ms | ~6,000/s (8 cores) | 71 KB |
| **Sign B-B + Visible PNG (ECDSA)** | 151 µs | ~6,600/s (1 core) | 182 KB |
| **Sign B-B (500p, 10 MB, `SignToWriter`)** | 4.47 ms | **2.25 GB/s** | **112 KB** |
| **Validate B-LT (500p, 10 MB, `/DSS` + Shadow Attack)** | 4.83 ms | **2.10 GB/s** | **308 KB** |

*For B-T / B-LT, OCSP/CRL/AIA responses are cached in memory, so throughput is bounded by your TSA provider.*

---

## Reference

### REST API Endpoints
| Endpoint | Description |
|---|---|
| `POST /v1/sign` | Sign a PDF (`b`, `t`, `lt`, visible/invisible, `.p12` or PEM) |
| `POST /v1/prepare` | Step 1 of 2-step external signing (`session_id` + `digest_base64`) |
| `POST /v1/complete` | Step 2 of 2-step external signing (embeds external signature) |
| `POST /v1/extend` | Append `/DSS` + `/VRI` to upgrade a signed PDF to PAdES-B-LT |
| `POST /v1/validate` | Validate signatures and return a JSON report |
| `GET /openapi.yaml` | OpenAPI 3.1 specification |
| `GET /healthz` | Health check |

### Server Flags
| Flag | Default | Description |
|---|---|---|
| `--addr` | `:8080` | HTTP listen address |
| `--tsa` | `$OPENSIG_TSA_URL` | Default RFC 3161 TSA URL |
| `--ca` | `$OPENSIG_CA_BUNDLE` | Default PEM Root CA bundle for validation |
| `--live-revocation` | `false` | Allow live OCSP/CRL lookups if missing from `/DSS` |
| `--allow-custom-tsa` | `false` | Allow per-request `tsa_url` (keep `false` in prod for SSRF safety) |
| `--max-sessions` | `256` | Max concurrent `/v1/prepare` sessions (5m TTL, 64-way sharded) |
| `--ui` | `false` | Serve web UI at `GET /` (API-only when `false`) |
| `--demo` | `false` | Enable `/v1/demo/*` endpoints (requires `-tags demo`) |

### Resource Limits
- **Image:** ~16 MB (`distroless`) · **Idle RAM:** ~15 MB
- **Upload limit:** `50 MiB` · **Revocation cache:** `4,096` entries · **Max objects/PDF:** `10,000,000`
- **Scaling:** `/v1/sign`, `/v1/extend`, and `/v1/validate` are stateless; use sticky sessions for multi-replica `/v1/prepare` + `/v1/complete`.

---

## Testing & Verification
```bash
go vet ./... && go test -race ./...
go vet -tags demo ./... && go test -tags demo -race ./...
everystate specs/PAdESLifecycle.tla && everystate specs/SigningConcurrency.tla
```

See [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under [Apache 2.0](LICENSE).
