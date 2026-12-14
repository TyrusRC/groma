package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	FormatGeneric = "generic"
	FormatSlack   = "slack"

	// SignatureHeader carries "sha256=<hex HMAC of the body>" when a secret is set.
	SignatureHeader = "X-Groma-Signature"

	requestTimeout   = 10 * time.Second
	maxResponseBytes = 64 << 10
	maxRedirects     = 3
)

// Options configure one webhook delivery.
type Options struct {
	URL    string
	Format string // generic (default) or slack
	// AllowInsecureHTTP permits http:// to non-loopback hosts.
	AllowInsecureHTTP bool
	// Secret, when set, signs the body with HMAC-SHA256. It comes from the
	// environment, never a flag, so it stays out of the process list.
	Secret string

	// Test hooks.
	tlsConfig *tls.Config
	lookup    func(ctx context.Context, host string) ([]netip.Addr, error)
}

// RedactURL keeps only scheme and host: webhook URLs routinely carry the
// secret in their path (Slack, Teams), so they must never reach logs.
func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "<invalid webhook url>"
	}
	return u.Scheme + "://" + u.Host
}

// Validate checks the URL scheme and format before any network use.
func (o Options) Validate() error {
	u, err := url.Parse(o.URL)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return errors.New("webhook: invalid URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !o.AllowInsecureHTTP && !isLoopbackHost(u.Hostname()) {
			return fmt.Errorf("webhook %s: http is only allowed for loopback; use https or --webhook-insecure", RedactURL(o.URL))
		}
	default:
		return fmt.Errorf("webhook %s: unsupported scheme %q", RedactURL(o.URL), u.Scheme)
	}
	switch strings.ToLower(o.Format) {
	case "", FormatGeneric, FormatSlack:
	default:
		return fmt.Errorf("invalid --webhook-format %q (want generic or slack)", o.Format)
	}
	return nil
}

// Send posts the summary. Errors never include the URL path or query.
func Send(ctx context.Context, o Options, s Summary) error {
	if err := o.Validate(); err != nil {
		return err
	}
	var body []byte
	var err error
	if strings.EqualFold(o.Format, FormatSlack) {
		body, err = json.Marshal(map[string]string{"text": s.SlackText()})
	} else {
		body, err = json.Marshal(s)
	}
	if err != nil {
		return fmt.Errorf("webhook: encoding payload: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("webhook: invalid URL")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "groma-webhook")
	if o.Secret != "" {
		mac := hmac.New(sha256.New, []byte(o.Secret))
		mac.Write(body)
		req.Header.Set(SignatureHeader, "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	resp, err := o.client(req.URL.Hostname()).Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // drop the URL the stdlib embeds
		}
		return fmt.Errorf("webhook %s: %w", RedactURL(o.URL), err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("webhook %s: HTTP %d", RedactURL(o.URL), resp.StatusCode)
	}
	return nil
}

func (o Options) client(originalHost string) *http.Client {
	lookup := o.lookup
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	allowLoopback := isLoopbackHost(originalHost)
	dialer := &net.Dialer{Timeout: requestTimeout}
	transport := &http.Transport{
		Proxy:               nil, // a proxy would make the dial-time IP check meaningless
		TLSClientConfig:     o.tlsConfig,
		TLSHandshakeTimeout: requestTimeout,
		DisableKeepAlives:   true,
		// Resolve here and dial the vetted IP itself, so DNS cannot answer
		// differently between the check and the connection; this also
		// re-checks every redirect hop.
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := resolve(ctx, lookup, host)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, ip := range ips {
				if err := checkAddr(ip, allowLoopback); err != nil {
					lastErr = err
					continue
				}
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = errors.New("no addresses")
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Transport: transport,
		Timeout:   requestTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects {
				return errors.New("too many redirects")
			}
			first := via[0].URL
			if !strings.EqualFold(req.URL.Hostname(), first.Hostname()) || req.URL.Port() != first.Port() {
				return errors.New("redirect to a different host refused")
			}
			if first.Scheme == "https" && req.URL.Scheme != "https" {
				return errors.New("redirect downgrading https refused")
			}
			return nil
		},
	}
}

func resolve(ctx context.Context, lookup func(context.Context, string) ([]netip.Addr, error), host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	ips, err := lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errors.New("no addresses")
	}
	return ips, nil
}

var (
	metadataAlibaba = netip.MustParseAddr("100.100.100.200")
	ulaPrefix       = netip.MustParsePrefix("fc00::/7") // includes fd00::/8
	nat64Prefix     = netip.MustParsePrefix("64:ff9b::/96")
	sixToFourPrefix = netip.MustParsePrefix("2002::/16")
	v4CompatPrefix  = netip.MustParsePrefix("::/96")
)

// embeddedIPv4 extracts the IPv4 address carried inside an IPv6 transition
// form — NAT64 (64:ff9b::a.b.c.d), 6to4 (2002:aabb:ccdd::) and the
// deprecated IPv4-compatible ::a.b.c.d — which a dual-stack host or a NAT64
// gateway can route straight to that IPv4 destination. IPv4-mapped
// addresses are handled by Unmap.
func embeddedIPv4(ip netip.Addr) (netip.Addr, bool) {
	if !ip.Is6() || ip.Is4In6() {
		return netip.Addr{}, false
	}
	b := ip.As16()
	switch {
	case nat64Prefix.Contains(ip):
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	case sixToFourPrefix.Contains(ip):
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	case v4CompatPrefix.Contains(ip) && !ip.IsLoopback() && !ip.IsUnspecified():
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	}
	return netip.Addr{}, false
}

// checkAddr is the SSRF guard applied to every resolved address. Link-local
// (cloud metadata at 169.254.169.254), ULA, unspecified and multicast are
// always refused; loopback only when the URL itself named a loopback host,
// so a public name cannot be pointed at local services.
func checkAddr(ip netip.Addr, allowLoopback bool) error {
	ip = ip.Unmap()
	if v4, ok := embeddedIPv4(ip); ok {
		// Never loopback: --webhook-insecure loopback is for a URL that
		// names localhost, not a transition address that hides it.
		if err := checkAddr(v4, false); err != nil {
			return fmt.Errorf("IPv6 transition address embeds %s: %w", v4, err)
		}
	}
	switch {
	case ip.IsLoopback():
		if allowLoopback {
			return nil
		}
		return errors.New("address resolves to loopback")
	case ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast(), ulaPrefix.Contains(ip), ip == metadataAlibaba:
		return errors.New("address is link-local, ULA or cloud-metadata: refused")
	case ip.IsUnspecified(), ip.IsMulticast():
		return errors.New("address is unspecified or multicast: refused")
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}
