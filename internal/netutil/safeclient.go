package netutil

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

var (
	// SharedSafeClient is a pooled HTTP client that blocks SSRF to private,
	// loopback, link-local, and cloud metadata IP addresses.
	SharedSafeClient = NewSafeClient(15*time.Second, false)

	// SharedPermissiveClient is a pooled HTTP client without IP restrictions,
	// intended only for local demo mode or controlled internal networks.
	SharedPermissiveClient = NewSafeClient(15*time.Second, true)
)

// NewSafeClient returns a pooled *http.Client. When allowPrivate is false,
// outbound connections to loopback, private, link-local, multicast, or
// unspecified IP addresses are blocked at dial time (preventing DNS rebinding SSRF).
func NewSafeClient(timeout time.Duration, allowPrivate bool) *http.Client {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	transport := &http.Transport{
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	if allowPrivate {
		transport.DialContext = dialer.DialContext
	} else {
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("netutil: invalid address %q: %w", addr, err)
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			for _, ipAddr := range ips {
				if err := ValidateIP(ipAddr.IP); err != nil {
					return nil, fmt.Errorf("netutil: blocked outbound host %q (%s): %w", host, ipAddr.IP.String(), err)
				}
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("netutil: no IPs resolved for %q", host)
			}
			// Dial the first validated IP directly to prevent DNS rebinding
			target := net.JoinHostPort(ips[0].IP.String(), port)
			return dialer.DialContext(ctx, network, target)
		}
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("netutil: too many redirects")
			}
			return ValidateURLScheme(req.URL.String())
		},
	}
}

// ValidateURLScheme ensures a URL uses http or https.
func ValidateURLScheme(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported URL scheme %q (only http/https allowed)", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("URL host is empty")
	}
	return nil
}

// ValidateIP rejects loopback, private (RFC1918/ULA), link-local (including cloud
// metadata 169.254.169.254), multicast, and unspecified addresses.
func ValidateIP(ip net.IP) error {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return errors.New("invalid IP address")
	}
	addr = addr.Unmap()
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return errors.New("outbound access to private/internal IP is blocked")
	}
	return nil
}
