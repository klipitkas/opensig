//go:build js && wasm

package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"syscall/js"
	"time"

	"github.com/klipitkas/opensig/pkg/pades"
)

func main() {
	api := js.Global().Get("Object").New()
	api.Set("sign", js.FuncOf(jsSign))
	api.Set("validate", js.FuncOf(jsValidate))
	api.Set("generateDemoCert", js.FuncOf(jsGenerateDemoCert))
	js.Global().Set("opensig", api)

	// Keep WASM runtime alive for browser calls
	select {}
}

func jsSign(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return jsError("usage: opensig.sign(pdfUint8Array, options)")
	}
	pdfBytes := copyFromJS(args[0])
	opts := args[1]

	var creds *pades.Credentials
	var err error
	if p12Val := opts.Get("p12"); !p12Val.IsUndefined() && !p12Val.IsNull() {
		p12Bytes := copyFromJS(p12Val)
		pass := getString(opts, "password", "")
		creds, err = pades.LoadPKCS12(p12Bytes, pass)
	} else {
		certPEM := []byte(getString(opts, "certPEM", ""))
		keyPEM := []byte(getString(opts, "keyPEM", ""))
		creds, err = pades.LoadPEM(certPEM, keyPEM)
	}
	if err != nil {
		return jsError(fmt.Sprintf("load credentials: %v", err))
	}

	var vis *pades.VisibleOptions
	if getBool(opts, "visible", false) {
		vis = &pades.VisibleOptions{
			Page:       getInt(opts, "page", 1),
			X:          getFloat(opts, "x", 50),
			Y:          getFloat(opts, "y", 95),
			Width:      getFloat(opts, "width", 250),
			Height:     getFloat(opts, "height", 90),
			CustomText: getString(opts, "customText", ""),
		}
		if imgVal := opts.Get("image"); !imgVal.IsUndefined() && !imgVal.IsNull() {
			vis.ImageBytes = copyFromJS(imgVal)
		}
	}

	var out bytes.Buffer
	err = pades.SignToWriter(context.Background(), pdfBytes, &out, pades.SignOptions{
		Level:         pades.LevelB,
		Signer:        creds.Signer,
		Certificate:   creds.Certificate,
		Chain:         creds.Chain,
		HashAlgorithm: crypto.SHA256,
		UseRSAPSS:     getBool(opts, "useRSAPSS", false),
		Name:          getString(opts, "name", ""),
		Reason:        getString(opts, "reason", ""),
		Location:      getString(opts, "location", ""),
		Visible:       vis,
	})
	if err != nil {
		return jsError(err.Error())
	}

	res := js.Global().Get("Object").New()
	res.Set("pdf", copyToJS(out.Bytes()))
	return res
}

func jsValidate(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return jsError("usage: opensig.validate(pdfUint8Array, [options])")
	}
	pdfBytes := copyFromJS(args[0])

	var roots *x509.CertPool
	if len(args) >= 2 && !args[1].IsUndefined() && !args[1].IsNull() {
		if caPEM := getString(args[1], "caPEM", ""); caPEM != "" {
			var err error
			roots, err = pades.LoadCertPoolPEM([]byte(caPEM))
			if err != nil {
				return jsError(fmt.Sprintf("invalid caPEM: %v", err))
			}
		}
	}

	report, err := pades.Validate(context.Background(), pdfBytes, pades.ValidateOptions{
		TrustRoots:          roots,
		CheckRevocation:     true,
		AllowLiveRevocation: false, // 100% offline in browser
	})
	if err != nil {
		return jsError(err.Error())
	}

	raw, err := json.Marshal(report)
	if err != nil {
		return jsError(err.Error())
	}
	return js.Global().Get("JSON").Call("parse", string(raw))
}

func jsGenerateDemoCert(_ js.Value, args []js.Value) any {
	cn := "Browser Demo Signer"
	if len(args) > 0 && args[0].Type() == js.TypeString && args[0].String() != "" {
		cn = args[0].String()
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return jsError(err.Error())
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"opensig WASM Local"}},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return jsError(err.Error())
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return jsError(err.Error())
	}

	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))

	res := js.Global().Get("Object").New()
	res.Set("certPEM", certPEM)
	res.Set("keyPEM", keyPEM)
	return res
}

func copyFromJS(v js.Value) []byte {
	n := v.Get("byteLength").Int()
	buf := make([]byte, n)
	js.CopyBytesToGo(buf, v)
	return buf
}

func copyToJS(b []byte) js.Value {
	arr := js.Global().Get("Uint8Array").New(len(b))
	js.CopyBytesToJS(arr, b)
	return arr
}

func jsError(msg string) js.Value {
	obj := js.Global().Get("Object").New()
	obj.Set("error", msg)
	return obj
}

func getString(obj js.Value, key, def string) string {
	v := obj.Get(key)
	if v.IsUndefined() || v.IsNull() || v.Type() != js.TypeString {
		return def
	}
	return v.String()
}

func getBool(obj js.Value, key string, def bool) bool {
	v := obj.Get(key)
	if v.IsUndefined() || v.IsNull() || v.Type() != js.TypeBoolean {
		return def
	}
	return v.Bool()
}

func getInt(obj js.Value, key string, def int) int {
	v := obj.Get(key)
	if v.IsUndefined() || v.IsNull() || v.Type() != js.TypeNumber {
		return def
	}
	return v.Int()
}

func getFloat(obj js.Value, key string, def float64) float64 {
	v := obj.Get(key)
	if v.IsUndefined() || v.IsNull() || v.Type() != js.TypeNumber {
		return def
	}
	return v.Float()
}
