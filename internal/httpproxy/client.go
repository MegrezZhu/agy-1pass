package httpproxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"agy-1pass/internal/scrub"
)

// MaxResponseBytes is the maximum number of response body bytes read before truncation.
const MaxResponseBytes = 256 * 1024

const (
	defaultTimeoutSeconds = 30
	maxTimeoutSeconds     = 120
)

var (
	placeholderRe = regexp.MustCompile(`\{\{([^{}]*)\}\}`)

	blockedPrefixes = []netip.Prefix{
		// IPv4 reserved / private / loopback / link-local / CGNAT / docs / multicast / broadcast.
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),

		// IPv6 reserved / loopback / mapped / NAT64 / tunneling / docs / benchmark / ULA / link-local / multicast.
		netip.MustParsePrefix("::/96"),
		netip.MustParsePrefix("::ffff:0:0/96"),
		netip.MustParsePrefix("::ffff:0:0:0/96"),
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("100::/64"),
		netip.MustParsePrefix("2001::/32"),
		netip.MustParsePrefix("2001:2::/48"),
		netip.MustParsePrefix("2001:10::/28"),
		netip.MustParsePrefix("2001:20::/28"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("3fff::/20"),
		netip.MustParsePrefix("5f00::/16"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("fec0::/10"),
		netip.MustParsePrefix("ff00::/8"),
	}
)

// SecretResolver resolves a header placeholder (alias or op:// ref) for the validated targetHost.
type SecretResolver func(ctx context.Context, placeholder string, targetHost string) (string, error)

// Request describes an outbound HTTP request executed by Client.Do.
type Request struct {
	Method         string
	URL            string
	Headers        map[string]string
	Body           string
	TimeoutSeconds int
}

// Response is the scrubbed HTTP response returned to the caller.
type Response struct {
	StatusCode int
	Headers    map[string]string
	Body       string
	Truncated  bool
}

// Option configures a Client. Testing options are explicitly named *ForTesting
// so production callers retain strict SSRF and HTTPS defaults.
type Option func(*Client)

// Client performs secret-injecting outbound HTTPS requests with SSRF protection,
// disabled redirects, bounded response size, and multi-encoding response scrubbing.
type Client struct {
	allowPrivateForTesting bool
	allowHTTPForTesting    bool
	tlsConfigForTesting    *tls.Config
	testTransport          http.RoundTripper
	lookupNetIP            func(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// NewClient constructs a hardened Client with optional overrides.
func NewClient(opts ...Option) *Client {
	c := &Client{
		lookupNetIP: net.DefaultResolver.LookupNetIP,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

// WithAllowPrivateForTesting permits connecting to private/loopback IP addresses
// (for example, httptest.NewTLSServer on 127.0.0.1). Never use in production.
func WithAllowPrivateForTesting() Option {
	return func(c *Client) {
		c.allowPrivateForTesting = true
	}
}

// WithAllowHTTPForTesting permits plain http:// URLs for local tests only.
// Never use in production.
func WithAllowHTTPForTesting() Option {
	return func(c *Client) {
		c.allowHTTPForTesting = true
	}
}

// WithTLSConfigForTesting configures a custom TLS config (such as httptest's self-signed CA)
// while still exercising the DNS-pinned DialContext and SNI verification.
func WithTLSConfigForTesting(cfg *tls.Config) Option {
	return func(c *Client) {
		if cfg != nil {
			c.tlsConfigForTesting = cfg.Clone()
		}
	}
}

// WithTestTransport injects a custom http.RoundTripper for unit tests.
// URL validation, header placeholder substitution, disabled redirects, size limits,
// and response/error scrubbing are still enforced.
func WithTestTransport(rt http.RoundTripper) Option {
	return func(c *Client) {
		c.testTransport = rt
	}
}

// WithResolverForTesting overrides DNS resolution for deterministic unit tests.
func WithResolverForTesting(lookup func(ctx context.Context, network, host string) ([]netip.Addr, error)) Option {
	return func(c *Client) {
		if lookup != nil {
			c.lookupNetIP = lookup
		}
	}
}

// IsBlockedIP reports whether ip must be blocked to prevent SSRF attacks.
// It unmaps IPv4-mapped IPv6 addresses before checking loopback, private, link-local,
// cloud metadata, CGNAT, multicast, broadcast, unspecified, tunneling, and reserved ranges.
func IsBlockedIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	if ip.Zone() != "" {
		return true
	}
	ip = ip.Unmap()

	if ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() {
		return true
	}

	for _, prefix := range blockedPrefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// Do validates the request, resolves {{placeholder}} tokens in non-Host headers,
// executes the request over a DNS-rebinding-safe HTTPS connection with redirects disabled,
// and scrubs all resolved secrets from response headers, body, and any returned errors.
func (c *Client) Do(ctx context.Context, req Request, resolver SecretResolver) (*Response, error) {
	if c == nil {
		return nil, errors.New("httpproxy client is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	if !isValidToken(method) {
		return nil, fmt.Errorf("invalid HTTP method %q", req.Method)
	}

	rawURL := strings.TrimSpace(req.URL)
	if rawURL == "" {
		return nil, errors.New("request URL is empty")
	}
	if strings.Contains(rawURL, "{{") || strings.Contains(rawURL, "}}") {
		return nil, errors.New("secret placeholders are not allowed in request URL or query string")
	}

	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid request URL: %w", err)
	}
	scheme := strings.ToLower(parsedURL.Scheme)
	if scheme != "https" && !(c.allowHTTPForTesting && scheme == "http") {
		return nil, fmt.Errorf("disallowed URL scheme %q: only https is permitted", parsedURL.Scheme)
	}
	if parsedURL.User != nil {
		return nil, errors.New("embedded userinfo is not allowed in request URL")
	}

	targetHostname := parsedURL.Hostname()
	if targetHostname == "" {
		return nil, errors.New("request URL has empty host")
	}
	if portStr := parsedURL.Port(); portStr != "" {
		portNum, err := strconv.Atoi(portStr)
		if err != nil || portNum < 1 || portNum > 65535 {
			return nil, fmt.Errorf("invalid port %q in request URL", portStr)
		}
	}

	// Reject literal blocked IPs immediately before invoking the secret resolver.
	if ip, err := netip.ParseAddr(targetHostname); err == nil {
		if !c.allowPrivateForTesting && IsBlockedIP(ip) {
			return nil, fmt.Errorf("target IP %q is blocked by SSRF policy", targetHostname)
		}
	}

	timeoutSec := req.TimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = defaultTimeoutSeconds
	} else if timeoutSec > maxTimeoutSeconds {
		timeoutSec = maxTimeoutSeconds
	}
	reqCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	// Resolve header placeholders deterministically.
	headerKeys := make([]string, 0, len(req.Headers))
	for k := range req.Headers {
		headerKeys = append(headerKeys, k)
	}
	sort.Strings(headerKeys)

	resolvedByPlaceholder := make(map[string]string)
	var resolvedSecrets []string
	resolvedHeaders := make(http.Header, len(req.Headers))

	scrubError := func(err error) error {
		if err == nil {
			return nil
		}
		if len(resolvedSecrets) == 0 {
			return err
		}
		s := scrub.New(resolvedSecrets)
		return errors.New(s.Scrub(err.Error()))
	}

	for _, k := range headerKeys {
		v := req.Headers[k]
		if strings.Contains(k, "{{") || strings.Contains(k, "}}") {
			return nil, scrubError(errors.New("secret placeholders are not allowed in header names"))
		}
		if !isValidToken(k) {
			return nil, scrubError(fmt.Errorf("invalid HTTP header name %q", k))
		}
		if strings.ContainsAny(v, "\r\n") {
			return nil, scrubError(fmt.Errorf("header %q contains invalid CR/LF characters", k))
		}

		if strings.EqualFold(k, "Host") {
			if strings.Contains(v, "{{") || strings.Contains(v, "}}") {
				return nil, scrubError(errors.New("secret placeholders are not allowed in Host header"))
			}
			if !strings.EqualFold(strings.TrimSpace(v), parsedURL.Host) {
				return nil, scrubError(errors.New("overriding Host header to a different host is not allowed"))
			}
			continue
		}

		matches := placeholderRe.FindAllStringSubmatch(v, -1)
		for _, m := range matches {
			ph := strings.TrimSpace(m[1])
			if ph == "" {
				return nil, scrubError(fmt.Errorf("empty secret placeholder in header %q", k))
			}
			if _, ok := resolvedByPlaceholder[ph]; ok {
				continue
			}
			if resolver == nil {
				return nil, scrubError(fmt.Errorf("secret resolver is required for placeholder %q", ph))
			}
			secretVal, err := resolver(reqCtx, ph, targetHostname)
			if err != nil {
				return nil, scrubError(fmt.Errorf("resolve secret %q: %w", ph, err))
			}
			resolvedSecrets = append(resolvedSecrets, secretVal)
			if strings.ContainsAny(secretVal, "\r\n") {
				return nil, scrubError(fmt.Errorf("resolved secret for %q contains CR/LF characters invalid for HTTP headers", ph))
			}
			resolvedByPlaceholder[ph] = secretVal
		}

		substituted := placeholderRe.ReplaceAllStringFunc(v, func(match string) string {
			sub := placeholderRe.FindStringSubmatch(match)
			if len(sub) < 2 {
				return match
			}
			return resolvedByPlaceholder[strings.TrimSpace(sub[1])]
		})
		resolvedHeaders.Set(k, substituted)
	}

	scrubber := scrub.New(resolvedSecrets)

	var bodyReader io.Reader
	if req.Body != "" {
		bodyReader = strings.NewReader(req.Body)
	}
	httpReq, err := http.NewRequestWithContext(reqCtx, method, parsedURL.String(), bodyReader)
	if err != nil {
		return nil, errors.New(scrubber.Scrub(fmt.Sprintf("build HTTP request: %v", err)))
	}
	for k, vals := range resolvedHeaders {
		for _, val := range vals {
			httpReq.Header.Add(k, val)
		}
	}

	var transport http.RoundTripper
	if c.testTransport != nil {
		transport = c.testTransport
	} else {
		t := c.newSafeTransport(targetHostname, time.Duration(timeoutSec)*time.Second)
		defer t.CloseIdleConnections()
		transport = t
	}

	httpClient := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	httpResp, err := httpClient.Do(httpReq)
	if err != nil {
		return nil, errors.New(scrubber.Scrub(fmt.Sprintf("execute HTTP request: %v", err)))
	}
	defer httpResp.Body.Close()

	rawBody, err := io.ReadAll(io.LimitReader(httpResp.Body, MaxResponseBytes+1))
	if err != nil {
		return nil, errors.New(scrubber.Scrub(fmt.Sprintf("read HTTP response body: %v", err)))
	}

	truncated := false
	if len(rawBody) > MaxResponseBytes {
		truncated = true
		rawBody = rawBody[:MaxResponseBytes]
	}

	respHeaders := make(map[string]string, len(httpResp.Header))
	for k, vals := range httpResp.Header {
		scrubbedKey := scrubber.Scrub(k)
		scrubbedVal := scrubber.Scrub(strings.Join(vals, ", "))
		respHeaders[scrubbedKey] = scrubbedVal
	}

	return &Response{
		StatusCode: httpResp.StatusCode,
		Headers:    respHeaders,
		Body:       scrubber.Scrub(string(rawBody)),
		Truncated:  truncated,
	}, nil
}

func (c *Client) newSafeTransport(targetHostname string, timeout time.Duration) *http.Transport {
	var tlsCfg *tls.Config
	if c.tlsConfigForTesting != nil {
		tlsCfg = c.tlsConfigForTesting.Clone()
	} else {
		tlsCfg = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
	}
	// Pin TLS SNI & hostname verification to the validated request hostname
	// because DialContext connects directly to a verified IP address.
	tlsCfg.ServerName = targetHostname

	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	return &http.Transport{
		Proxy:                 nil, // Never allow HTTP_PROXY/HTTPS_PROXY to hijack secrets or bypass SSRF checks.
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          1,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: timeout,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("invalid dial address %q: %w", addr, err)
			}

			// Direct IP literal.
			if ip, err := netip.ParseAddr(host); err == nil {
				if !c.allowPrivateForTesting && IsBlockedIP(ip) {
					return nil, fmt.Errorf("blocked SSRF target IP %s", ip.String())
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			}

			// DNS-rebinding-safe resolution: resolve once, validate EVERY IP, then dial a verified IP directly.
			ips, err := c.lookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, fmt.Errorf("DNS lookup failed for %q: %w", host, err)
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("DNS lookup returned no IP addresses for %q", host)
			}

			verified := make([]netip.Addr, 0, len(ips))
			for _, ip := range ips {
				if !c.allowPrivateForTesting && IsBlockedIP(ip) {
					return nil, fmt.Errorf("blocked SSRF resolved IP %s for host %q", ip.String(), host)
				}
				verified = append(verified, ip.Unmap())
			}

			var lastErr error
			for _, ip := range verified {
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, fmt.Errorf("dial verified IP for %q failed: %w", host, lastErr)
		},
	}
}

func isValidToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r > 0x7f || unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
		if strings.ContainsRune(`()<>@,;:\"/[]?={}`, r) {
			return false
		}
	}
	return true
}
