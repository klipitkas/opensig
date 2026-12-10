package main

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/klipitkas/opensig/internal/server"
	"github.com/klipitkas/opensig/pkg/fulcio"
	"github.com/klipitkas/opensig/pkg/pades"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "sign":
		err = runSign(args)
	case "sign-keyless":
		err = runSignKeyless(args)
	case "extend":
		err = runExtend(args)
	case "validate":
		err = runValidate(args)
	case "serve":
		err = runServe(args)
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		usage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `opensig - Pure-Go PAdES (B-B / B-T / B-LT) PDF signing & validation tool

Usage:
  opensig sign         --in doc.pdf --out signed.pdf (--p12 cert.p12 [--pass secret] | --cert cert.pem --key key.pem) [options]
  opensig sign-keyless --in doc.pdf --out signed.pdf --oidc-token <jwt> [--fulcio https://fulcio.sigstore.dev] [--tsa http://...]
  opensig extend       --in signed.pdf --out extended.pdf [--extra-certs chain.pem]
  opensig validate     --in signed.pdf [--ca roots.pem] [--live-revocation] [--json]
  opensig serve        [--addr :8080] [--tsa http://...] [--ca roots.pem] [--live-revocation]
`)
}

func runSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	inPath := fs.String("in", "", "Input PDF path (required)")
	outPath := fs.String("out", "", "Output signed PDF path (required)")
	p12Path := fs.String("p12", "", "PKCS#12 (.p12/.pfx) keystore path")
	pass := fs.String("pass", "", "PKCS#12 password")
	certPath := fs.String("cert", "", "PEM certificate path (alternative to --p12)")
	keyPath := fs.String("key", "", "PEM private key path (alternative to --p12)")
	levelStr := fs.String("level", "b", "PAdES level: b, t, or lt")
	tsaURL := fs.String("tsa", "", "RFC 3161 TSA URL (required for t and lt)")
	name := fs.String("name", "", "Signer display name")
	reason := fs.String("reason", "", "Signing reason")
	location := fs.String("location", "", "Signing location")
	visible := fs.Bool("visible", false, "Render a visible signature stamp")
	page := fs.Int("page", 1, "Page number for visible stamp (1-based)")
	x := fs.Float64("x", 36, "Stamp lower-left X coordinate (points)")
	y := fs.Float64("y", 36, "Stamp lower-left Y coordinate (points)")
	width := fs.Float64("width", 200, "Stamp width (points)")
	height := fs.Float64("height", 70, "Stamp height (points)")
	customText := fs.String("text", "", "Custom stamp text (newline-separated)")
	imgPath := fs.String("image", "", "Optional PNG or JPEG stamp image path")
	_ = fs.Parse(args)

	if *inPath == "" || *outPath == "" {
		return fmt.Errorf("--in and --out are required")
	}
	pdfBytes, err := os.ReadFile(*inPath)
	if err != nil {
		return err
	}

	var creds *pades.Credentials
	if *p12Path != "" {
		data, err := os.ReadFile(*p12Path)
		if err != nil {
			return err
		}
		creds, err = pades.LoadPKCS12(data, *pass)
		if err != nil {
			return err
		}
	} else if *certPath != "" && *keyPath != "" {
		certData, err := os.ReadFile(*certPath)
		if err != nil {
			return err
		}
		keyData, err := os.ReadFile(*keyPath)
		if err != nil {
			return err
		}
		creds, err = pades.LoadPEM(certData, keyData)
		if err != nil {
			return err
		}
	} else {
		return fmt.Errorf("provide --p12 or both --cert and --key")
	}

	level, ok := pades.ParseLevel(*levelStr)
	if !ok {
		return fmt.Errorf("invalid --level %q (use b, t, or lt)", *levelStr)
	}

	var tsaCfg *pades.TSAConfig
	if *tsaURL != "" {
		tsaCfg = &pades.TSAConfig{URL: *tsaURL}
	}

	var vis *pades.VisibleOptions
	if *visible {
		vis = &pades.VisibleOptions{
			Page:       *page,
			X:          *x,
			Y:          *y,
			Width:      *width,
			Height:     *height,
			CustomText: *customText,
		}
		if *imgPath != "" {
			imgBytes, err := os.ReadFile(*imgPath)
			if err != nil {
				return err
			}
			vis.ImageBytes = imgBytes
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	signed, err := pades.Sign(ctx, pdfBytes, pades.SignOptions{
		Level:         level,
		Signer:        creds.Signer,
		Certificate:   creds.Certificate,
		Chain:         creds.Chain,
		HashAlgorithm: crypto.SHA256,
		Name:          *name,
		Reason:        *reason,
		Location:      *location,
		Visible:       vis,
		TSA:           tsaCfg,
	})
	if err != nil {
		return err
	}

	if err := os.WriteFile(*outPath, signed, 0o644); err != nil {
		return err
	}
	fmt.Printf("Signed %s -> %s (%s, %d bytes)\n", *inPath, *outPath, level, len(signed))
	return nil
}

func runSignKeyless(args []string) error {
	fs := flag.NewFlagSet("sign-keyless", flag.ExitOnError)
	inPath := fs.String("in", "", "Input PDF path (required)")
	outPath := fs.String("out", "", "Output signed PDF path (required)")
	oidcToken := fs.String("oidc-token", os.Getenv("OPENSIG_OIDC_TOKEN"), "OIDC identity JWT (or set OPENSIG_OIDC_TOKEN)")
	fulcioURL := fs.String("fulcio", fulcio.DefaultFulcioURL, "Sigstore Fulcio v2 URL")
	tsaURL := fs.String("tsa", os.Getenv("OPENSIG_TSA_URL"), "RFC 3161 TSA URL (recommended for PAdES-B-T)")
	reason := fs.String("reason", "Keyless Sigstore Signature", "Signing reason")
	location := fs.String("location", "", "Signing location")
	visible := fs.Bool("visible", false, "Render a visible signature stamp")
	page := fs.Int("page", 1, "Page number for visible stamp (1-based)")
	x := fs.Float64("x", 36, "Stamp lower-left X coordinate (points)")
	y := fs.Float64("y", 36, "Stamp lower-left Y coordinate (points)")
	width := fs.Float64("width", 220, "Stamp width (points)")
	height := fs.Float64("height", 75, "Stamp height (points)")
	_ = fs.Parse(args)

	if *inPath == "" || *outPath == "" {
		return fmt.Errorf("--in and --out are required")
	}
	if *oidcToken == "" {
		return fmt.Errorf("--oidc-token (or OPENSIG_OIDC_TOKEN) is required")
	}
	pdfBytes, err := os.ReadFile(*inPath)
	if err != nil {
		return err
	}

	var tsaCfg *pades.TSAConfig
	if *tsaURL != "" {
		tsaCfg = &pades.TSAConfig{URL: *tsaURL}
	}
	var vis *pades.VisibleOptions
	if *visible {
		vis = &pades.VisibleOptions{Page: *page, X: *x, Y: *y, Width: *width, Height: *height}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	signed, err := fulcio.SignKeyless(ctx, pdfBytes, fulcio.KeylessOptions{
		FulcioURL: *fulcioURL,
		OIDCToken: *oidcToken,
		TSA:       tsaCfg,
		Reason:    *reason,
		Location:  *location,
		Visible:   vis,
	})
	if err != nil {
		return err
	}
	if err := os.WriteFile(*outPath, signed, 0o644); err != nil {
		return err
	}
	fmt.Printf("Keyless-signed %s -> %s (%d bytes via %s)\n", *inPath, *outPath, len(signed), *fulcioURL)
	return nil
}

func runExtend(args []string) error {
	fs := flag.NewFlagSet("extend", flag.ExitOnError)
	inPath := fs.String("in", "", "Input signed PDF path (required)")
	outPath := fs.String("out", "", "Output extended PDF path (required)")
	extraCertsPath := fs.String("extra-certs", "", "Optional PEM file with additional CA certificates")
	_ = fs.Parse(args)

	if *inPath == "" || *outPath == "" {
		return fmt.Errorf("--in and --out are required")
	}
	pdfBytes, err := os.ReadFile(*inPath)
	if err != nil {
		return err
	}
	var extra []*x509.Certificate
	if *extraCertsPath != "" {
		pemData, err := os.ReadFile(*extraCertsPath)
		if err != nil {
			return err
		}
		extra, err = pades.ParseCertsPEM(pemData)
		if err != nil {
			return err
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	extended, err := pades.Extend(ctx, pdfBytes, pades.ExtendOptions{
		Level:      pades.LevelLT,
		ExtraCerts: extra,
	})
	if err != nil {
		return err
	}
	if err := os.WriteFile(*outPath, extended, 0o644); err != nil {
		return err
	}
	fmt.Printf("Extended %s -> %s (%s, %d bytes)\n", *inPath, *outPath, pades.LevelLT, len(extended))
	return nil
}

func runValidate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ExitOnError)
	inPath := fs.String("in", "", "Input PDF path (required)")
	caPath := fs.String("ca", "", "Optional PEM root CA bundle")
	liveRev := fs.Bool("live-revocation", false, "Allow live OCSP/CRL network lookups")
	asJSON := fs.Bool("json", false, "Output JSON report")
	_ = fs.Parse(args)

	if *inPath == "" {
		return fmt.Errorf("--in is required")
	}
	pdfBytes, err := os.ReadFile(*inPath)
	if err != nil {
		return err
	}

	var roots *x509.CertPool
	if *caPath != "" {
		caData, err := os.ReadFile(*caPath)
		if err != nil {
			return err
		}
		roots, err = pades.LoadCertPoolPEM(caData)
		if err != nil {
			return err
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	report, err := pades.Validate(ctx, pdfBytes, pades.ValidateOptions{
		TrustRoots:          roots,
		CheckRevocation:     true,
		AllowLiveRevocation: *liveRev,
	})
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		status := "INVALID"
		if report.Valid {
			status = "VALID"
		}
		fmt.Printf("Document: %s (%d signature(s), DSS=%v)\n", status, report.SignatureCount, report.HasDSS)
		for i, sig := range report.Signatures {
			signerCN := "<unknown>"
			if sig.Signer != nil {
				signerCN = sig.Signer.CommonName
			}
			fmt.Printf("  [%d] %s | Level=%s | Valid=%v | Signer=%s | Trusted=%v\n",
				i+1, sig.FieldName, sig.DetectedLevel, sig.Valid, signerCN, sig.ChainTrusted)
			if sig.Timestamp != nil && sig.Timestamp.Present {
				fmt.Printf("      Timestamp: Valid=%v Time=%s\n", sig.Timestamp.Valid, sig.Timestamp.Time.Format(time.RFC3339))
			}
			if sig.Revocation != nil {
				fmt.Printf("      Revocation: Status=%s Source=%s\n", sig.Revocation.Status, sig.Revocation.Source)
			}
			if len(sig.Errors) > 0 {
				fmt.Printf("      Errors: %s\n", strings.Join(sig.Errors, "; "))
			}
		}
	}

	if !report.Valid {
		os.Exit(2)
	}
	return nil
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", ":8080", "HTTP listen address")
	tsaURL := fs.String("tsa", os.Getenv("OPENSIG_TSA_URL"), "Default RFC 3161 TSA URL")
	caPath := fs.String("ca", os.Getenv("OPENSIG_CA_BUNDLE"), "Optional default PEM root CA bundle")
	liveRev := fs.Bool("live-revocation", false, "Allow live OCSP/CRL lookups by default")
	allowCustomTSA := fs.Bool("allow-custom-tsa", false, "Allow callers to pass custom tsa_url (disabled in prod for SSRF safety)")
	maxSessions := fs.Int("max-sessions", 256, "Maximum concurrent 2-step /v1/prepare sessions")
	enableUI := fs.Bool("ui", false, "Mount interactive web UI at GET /")
	enableDemo := fs.Bool("demo", false, "Enable demo kit endpoints (requires building with -tags demo)")
	_ = fs.Parse(args)

	var roots *x509.CertPool
	if *caPath != "" {
		caData, err := os.ReadFile(*caPath)
		if err != nil {
			return fmt.Errorf("read --ca: %w", err)
		}
		roots, err = pades.LoadCertPoolPEM(caData)
		if err != nil {
			return err
		}
	}

	srv := server.New(server.Config{
		DefaultTSAURL:       *tsaURL,
		DefaultTrustRoots:   roots,
		AllowLiveRevocation: *liveRev,
		AllowCustomTSAURL:   *allowCustomTSA,
		MaxSessions:         *maxSessions,
		EnableUI:            *enableUI,
		EnableDemo:          *enableDemo,
	})

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv.StartReaper(ctx)

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	fmt.Printf("opensig PAdES API listening on %s (ui=%v, demo=%v, OpenAPI: http://localhost%s/openapi.yaml)\n",
		*addr, *enableUI || *enableDemo, *enableDemo, *addr)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}
