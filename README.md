<p align="center">
  <img src="assets/logo.svg" width="300" alt="opensig — PAdES PDF Signing">
</p>

<p align="center">
  <strong>Fast, zero-JVM PAdES (ETSI EN 319 142-1) PDF signing, extension, and validation in Go.</strong><br>
  Supports <strong>PAdES-B-B</strong>, <strong>PAdES-B-T</strong>, and <strong>PAdES-B-LT</strong> as a Go library, single static CLI binary, or ~15 MB Docker REST API.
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
  <a href="https://opensig.servd.cc/openapi.yaml">OpenAPI 3.1 Spec</a> &nbsp;&middot;&nbsp;
  <a href="#quick-start">Quick Start</a> &nbsp;&middot;&nbsp;
  <a href="#performance--capacity">Benchmarks</a>
</p>

<p align="center">
  <a href="https://opensig.servd.cc">
    <img src="assets/demo-preview.png" width="880" alt="opensig PAdES Studio — live PAdES-B-LT signing and validation">
  </a>
</p>

---

## Why opensig?

| | **opensig** | **EU `esig/dss` (Java)** |
|---|---|---|
| **Runtime & Image Size** | Single static Go binary · **~15 MB** distroless image | JVM + Maven · **350+ MB** image |
| **Idle Memory / Startup** | **~15 MB RAM** · **< 50 ms** cold start | ~400+ MB RAM · 5–15 s startup |
| **10 MB PDF Signing** | **4.47 ms · 112 KB RAM** (`SignToWriter`, **2.25 GB/s**) | Higher heap overhead |
| **Language Integration** | Any language via **REST + OpenAPI 3.1**, CLI, or Go lib | Java-native (verbose SOAP/REST DTOs) |
| **External KMS / HSM** | Built-in stateless **2-step signing** (`/v1/prepare` → `/v1/complete`) | Custom Java token adapters |
| **Security & Verification** | Stdlib crypto, Shadow Attack check, SSRF guard, **TLA+ verified** | Full EU LOTL/TSL + XAdES/CAdES/JAdES |
| **License** | **Apache 2.0** | LGPL-2.1 |

> **Scope:** `opensig` focuses exclusively on **PAdES (B-B / B-T / B-LT)** for PDFs—giving you RSA (PKCS#1 v1.5 & **RSA-PSS**), ECDSA (P-256 / P-384), visible PNG/JPEG stamps, RFC 3161 timestamps, `/DSS` + `/VRI` offline revocation, and PDF Shadow Attack protection without carrying a JVM.

---

## Quick Start

### Docker (Production, ~15 MB, no demo code)
```bash
docker build -t opensig .
docker run -p 8080:8080 -e OPENSIG_TSA_URL="http://timestamp.digicert.com" opensig
```

### Local Interactive Demo (Zero Setup)
Includes a built-in sample PDF, demo `.p12` signer, local RFC 3161 TSA, and local OCSP responder:
```bash
go run -tags demo ./cmd/opensig serve --addr :8080 --demo
# Open http://localhost:8080
```

### REST API
```bash
# Sign a PDF (PAdES-B-LT with visible stamp)
curl -X POST http://localhost:8080/v1/sign \
  -F file=@contract.pdf -F p12=@signer.p12 -F password=secret \
  -F level=lt -F visible=true -F x=50 -F y=95 -F width=250 -F height=90 \
  -o signed.pdf

# Validate a signed PDF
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

// Stream directly to any io.Writer with O(1) ~27-112 KB working memory
err := pades.SignToWriter(ctx, pdfBytes, outWriter, pades.SignOptions{
    Level:       pades.LevelT,
    Signer:      creds.Signer,
    Certificate: creds.Certificate,
    Chain:       creds.Chain,
    UseRSAPSS:   true,
    TSA:         &pades.TSAConfig{URL: "http://timestamp.digicert.com"},
    Visible:     &pades.VisibleOptions{Page: 1, X: 50, Y: 95, Width: 250, Height: 90},
    Reason:      "Approved",
})

report, err := pades.Validate(ctx, signedBytes, pades.ValidateOptions{
    TrustRoots:      rootPool,
    CheckRevocation: true,
})
```

---

## How It Works

### PAdES Incremental PDF Structure
Original PDF bytes are **never mutated**. Each level appends a clean incremental revision (supporting both classic `xref` tables and PDF 1.5+ `/XRef` + `/ObjStm` streams):

```mermaid
flowchart LR
    A["Original PDF"] --> B["Revision 1: PAdES-B-B / B-T<br/>/Sig + ESSv2 + Optional RFC 3161 TSA"]
    B --> C["Revision 2: PAdES-B-LT<br/>/DSS + /VRI (Certs, OCSP, CRL)"]
    C --> D["Validation<br/>ByteRange + Shadow Attack + Chain + Offline LTV"]
```

### 2-Step External Signing (AWS KMS / HSM / Smart Card)
Keep private keys outside `opensig` using the sharded, single-use session flow:

```mermaid
sequenceDiagram
    participant Client
    participant opensig
    participant KMS as KMS / HSM
    Client->>opensig: POST /v1/prepare (PDF + public cert)
    opensig-->>Client: session_id + digest_base64
    Client->>KMS: Sign(digest_base64)
    KMS-->>Client: signature_base64
    Client->>opensig: POST /v1/complete (session_id + signature_base64)
    opensig-->>Client: Signed PAdES PDF
```

---

## Performance & Capacity

Measured on an 8-core Apple M1 Pro (`go test -run=^$ -bench=. -benchmem ./pkg/pades`):

| Operation | Latency | Throughput | Working Memory |
|---|---|---|---|
| **Sign B-B (1p, ECDSA P-256, `SignToWriter`)** | 56 µs | ~17,800/s (1 core) · **~26,400/s** (8 cores) | **27 KB** |
| **Sign B-B (1p, RSA-2048 / RSA-PSS)** | 1.1–1.2 ms | ~850/s (1 core) · ~6,000/s (8 cores) | 71 KB |
| **Sign B-B + Visible PNG Stamp (ECDSA)** | 151 µs | ~6,600/s (1 core) | 182 KB |
| **Sign B-B (500p, 10 MB, `SignToWriter`)** | 4.47 ms | **2.25 GB/s** (~224/s per core) | **112 KB** |
| **Validate B-LT (500p, 10 MB, `/DSS` + Shadow Attack)** | 4.83 ms | **2.10 GB/s** (~207/s per core) | **308 KB** |

> - **ECDSA P-256** delivers **4x–15x higher signing throughput** per CPU core than RSA-2048.
> - For **PAdES-B-T / B-LT**, OCSP/CRL/AIA responses are cached in memory (clamped to `NextUpdate - 5m`, max 15m), so throughput is bounded by your **RFC 3161 TSA provider’s rate limit**, not `opensig` CPU.
> - On 1–10 MB PDFs, a **10 Gbps NIC** saturates before `opensig` CPU does.

---

## Reference

<details>
<summary><strong>REST API Endpoints</strong></summary>

| Endpoint | Description |
|---|---|
| `POST /v1/sign` | Sign a PDF (`b`, `t`, `lt`, visible/invisible, `.p12` or PEM) |
| `POST /v1/prepare` | Step 1 of 2-step external signing (returns `session_id` + `digest_base64`) |
| `POST /v1/complete` | Step 2 of 2-step external signing (embeds external signature) |
| `POST /v1/extend` | Append `/DSS` + `/VRI` to upgrade a signed PDF to PAdES-B-LT |
| `POST /v1/validate` | Validate all signatures and return a structured JSON report |
| `GET /openapi.yaml` | OpenAPI 3.1 specification |
| `GET /healthz` | Health check |

</details>

<details>
<summary><strong>Server Flags (Production vs. Dev)</strong></summary>

| Flag | Default | Description |
|---|---|---|
| `--addr` | `:8080` | HTTP listen address |
| `--tsa` | `$OPENSIG_TSA_URL` | Default RFC 3161 TSA URL |
| `--ca` | `$OPENSIG_CA_BUNDLE` | Default PEM Root CA trust bundle for validation |
| `--live-revocation` | `false` | Allow live OCSP/CRL lookups if missing from `/DSS` |
| `--allow-custom-tsa` | `false` | Allow callers to pass per-request `tsa_url` (keep `false` in prod for SSRF safety) |
| `--max-sessions` | `256` | Max concurrent `/v1/prepare` sessions (64-way sharded, 5m TTL) |
| `--ui` | `false` | Serve the web UI at `GET /` (API-only when `false`) |
| `--demo` | `false` | Enable `/v1/demo/*` endpoints (requires building with `-tags demo`) |

</details>

<details>
<summary><strong>Resource Limits & Scaling</strong></summary>

| Limit | Default | Notes |
|---|---|---|
| Max PDF upload size | `50 MiB` | Prevents single-request OOM |
| Max `/v1/prepare` sessions | `256` (5m TTL) | Returns `429` when full |
| Revocation cache | `4,096` entries | ~8–20 MB max RAM |
| Max PDF objects per file | `10,000,000` | Pointer-free `noscan` xref slice (~24 KB for a 500p PDF) |
| Reserved CMS signature slot | `16 KiB` | Configurable via `SignOptions.ContentsSize` |

- **Peak RAM formula:** `~25 MB + (in-flight HTTP uploads × avg PDF size) + (active /v1/prepare sessions × avg PDF size)`
- **Horizontal scaling:** `/v1/sign`, `/v1/extend`, and `/v1/validate` are 100% stateless. For multi-replica `/v1/prepare` + `/v1/complete`, enable sticky sessions on your load balancer.

</details>

---

## Testing, Benchmarks & Formal Verification

```bash
# Production & demo race-detector suites
go vet ./... && go test -race ./...
go vet -tags demo ./... && go test -tags demo -race ./...

# Benchmarks
go test -run=^$ -bench=. -benchmem ./pkg/pades

# TLA+ formal verification with everystate
everystate specs/PAdESLifecycle.tla
everystate specs/SigningConcurrency.tla
```

See [SECURITY.md](SECURITY.md) for vulnerability disclosure and [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines.

## License
Licensed under the [Apache License 2.0](LICENSE).
