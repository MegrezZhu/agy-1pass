package httpproxy

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agy-1pass/internal/scrub"
)

func TestIsBlockedIP(t *testing.T) {
	blocked := []string{
		// IPv4 loopback, private, link-local / cloud metadata, CGNAT, unspecified, multicast, broadcast, docs/bench.
		"0.0.0.0",
		"0.0.0.1",
		"10.0.0.1",
		"10.255.255.254",
		"100.64.0.1",
		"100.100.100.200",
		"100.127.255.254",
		"127.0.0.1",
		"127.255.255.254",
		"169.254.169.254",
		"169.254.0.1",
		"172.16.0.1",
		"172.31.255.254",
		"192.0.0.1",
		"192.0.2.1",
		"192.88.99.1",
		"192.168.0.1",
		"192.168.1.100",
		"198.18.0.1",
		"198.51.100.1",
		"203.0.113.1",
		"224.0.0.1",
		"239.255.255.250",
		"240.0.0.1",
		"255.255.255.255",

		// IPv6 loopback, ULA, link-local, multicast, unspecified, docs, NAT64, Teredo, 6to4.
		"::",
		"::1",
		"::127.0.0.1",
		"fc00::1",
		"fd12:3456:789a::1",
		"fe80::1",
		"fe80::1%eth0",
		"ff02::1",
		"2001:db8::1",
		"2001:2::1",
		"2001::1",
		"2002:7f00:1::1",
		"64:ff9b::169.254.169.254",
		"100::1",
		"3fff::1",

		// IPv4-mapped IPv6 bypass attempts (CRITICAL).
		"::ffff:169.254.169.254",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
		"::ffff:172.16.0.1",
		"::ffff:192.168.1.1",
		"::ffff:100.64.0.1",
		"::ffff:0.0.0.0",
	}

	for _, raw := range blocked {
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", raw, err)
		}
		if !IsBlockedIP(ip) {
			t.Errorf("IsBlockedIP(%q) = false, want true", raw)
		}
	}

	// Invalid zero-value Addr must be blocked.
	if !IsBlockedIP(netip.Addr{}) {
		t.Errorf("IsBlockedIP(invalid) = false, want true")
	}

	// Public routable IPs must be allowed.
	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"104.18.32.7",
		"172.15.255.255",
		"172.32.0.1",
		"100.63.255.255",
		"100.128.0.1",
		"2606:4700:4700::1111",
		"2001:4860:4860::8888",
		"::ffff:8.8.8.8", // Unmaps to public IPv4 8.8.8.8.
	}

	for _, raw := range allowed {
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", raw, err)
		}
		if IsBlockedIP(ip) {
			t.Errorf("IsBlockedIP(%q) = true, want false (public IP)", raw)
		}
	}
}

func TestDoValidationRejectsHTTPUserinfoURLAndHostPlaceholders(t *testing.T) {
	c := NewClient()
	ctx := context.Background()
	called := false
	resolver := func(ctx context.Context, placeholder, targetHost string) (string, error) {
		called = true
		return "secret-value-1234", nil
	}

	cases := []struct {
		name string
		req  Request
	}{
		{
			name: "http_scheme_rejected",
			req:  Request{Method: "GET", URL: "http://api.openai.com/v1/models"},
		},
		{
			name: "file_scheme_rejected",
			req:  Request{Method: "GET", URL: "file:///etc/passwd"},
		},
		{
			name: "userinfo_rejected",
			req:  Request{Method: "GET", URL: "https://user:pass@api.openai.com/v1/models"},
		},
		{
			name: "placeholder_in_url_path_rejected",
			req:  Request{Method: "GET", URL: "https://api.openai.com/{{OPENAI_API_KEY}}"},
		},
		{
			name: "placeholder_in_query_rejected",
			req:  Request{Method: "GET", URL: "https://api.openai.com/v1?key={{OPENAI_API_KEY}}"},
		},
		{
			name: "placeholder_in_host_header_rejected",
			req: Request{
				Method:  "GET",
				URL:     "https://api.openai.com/v1/models",
				Headers: map[string]string{"Host": "{{OPENAI_API_KEY}}.evil.com"},
			},
		},
		{
			name: "placeholder_in_header_name_rejected",
			req: Request{
				Method:  "GET",
				URL:     "https://api.openai.com/v1/models",
				Headers: map[string]string{"X-{{OPENAI_API_KEY}}": "1"},
			},
		},
		{
			name: "empty_placeholder_rejected",
			req: Request{
				Method:  "GET",
				URL:     "https://api.openai.com/v1/models",
				Headers: map[string]string{"Authorization": "Bearer {{   }}"},
			},
		},
		{
			name: "blocked_ip_literal_rejected_before_resolve",
			req: Request{
				Method:  "GET",
				URL:     "https://169.254.169.254/latest/meta-data/",
				Headers: map[string]string{"Authorization": "Bearer {{OPENAI_API_KEY}}"},
			},
		},
		{
			name: "blocked_ipv4_mapped_ipv6_literal_rejected",
			req: Request{
				Method:  "GET",
				URL:     "https://[::ffff:169.254.169.254]/latest/meta-data/",
				Headers: map[string]string{"Authorization": "Bearer {{OPENAI_API_KEY}}"},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			called = false
			if _, err := c.Do(ctx, tc.req, resolver); err == nil {
				t.Errorf("%s: expected error, got nil", tc.name)
			}
			if called {
				t.Errorf("%s: secret resolver should NOT have been called on invalid/blocked request", tc.name)
			}
		})
	}
}

func TestDoDNSRebindingRejectsIfAnyResolvedIPIsBlocked(t *testing.T) {
	// Even if one resolved IP is public, a single blocked IP in the DNS answer MUST fail closed.
	c := NewClient(WithResolverForTesting(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		return []netip.Addr{
			netip.MustParseAddr("93.184.216.34"),
			netip.MustParseAddr("::ffff:169.254.169.254"),
		}, nil
	}))

	secret := "sk-super-secret-token-9999"
	_, err := c.Do(context.Background(), Request{
		Method: "GET",
		URL:    "https://rebind.example.com/v1/test",
		Headers: map[string]string{
			"Authorization": "Bearer {{API_KEY}}",
		},
	}, func(ctx context.Context, placeholder, targetHost string) (string, error) {
		if placeholder != "API_KEY" || targetHost != "rebind.example.com" {
			t.Errorf("unexpected resolver args: (%q, %q)", placeholder, targetHost)
		}
		return secret, nil
	})
	if err == nil {
		t.Fatalf("expected SSRF DNS block error, got nil")
	}
	if !strings.Contains(err.Error(), "blocked SSRF") {
		t.Errorf("expected SSRF block error, got: %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error leaked secret: %v", err)
	}
}

func TestDoSubstitutionAndMultiEncodingScrubbingWithTLSServer(t *testing.T) {
	const secret = "sk-live/AbC+123=XyZ&99!"

	var capturedAuth atomic.Value
	var capturedHost atomic.Value

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuth.Store(r.Header.Get("Authorization"))
		capturedHost.Store(r.Host)

		rawBytes := []byte(secret)
		jsonEnc, _ := json.Marshal(secret)

		// Echo the secret in BOTH headers and body across multiple encodings!
		w.Header().Set("X-Echo-Raw", "tok="+secret)
		w.Header().Set("X-Echo-B64", base64.StdEncoding.EncodeToString(rawBytes))
		w.Header().Set("X-Echo-Hex", strings.ToUpper(hex.EncodeToString(rawBytes)))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)

		_, _ = fmt.Fprintf(w,
			"raw=%s\nb64=%s\nrawb64=%s\nurlb64=%s\nquery=%s\npath=%s\nhex=%s\nHEX=%s\njson=%s\n",
			secret,
			base64.StdEncoding.EncodeToString(rawBytes),
			base64.RawStdEncoding.EncodeToString(rawBytes),
			base64.URLEncoding.EncodeToString(rawBytes),
			url.QueryEscape(secret),
			url.PathEscape(secret),
			hex.EncodeToString(rawBytes),
			strings.ToUpper(hex.EncodeToString(rawBytes)),
			string(jsonEnc),
		)
	}))
	defer srv.Close()

	// Exercise our real DNS-pinned DialContext + TLS SNI ("example.com" is in httptest's cert SAN).
	srvURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse srv.URL: %v", err)
	}
	targetURL := fmt.Sprintf("https://example.com:%s/v1/echo", srvURL.Port())

	srvTLS := srv.Client().Transport.(*http.Transport).TLSClientConfig
	client := NewClient(
		WithAllowPrivateForTesting(),
		WithTLSConfigForTesting(srvTLS),
		WithResolverForTesting(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			if host != "example.com" {
				return nil, fmt.Errorf("unexpected lookup host %q", host)
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}),
	)

	var resolveCount atomic.Int32
	resp, err := client.Do(context.Background(), Request{
		Method: "POST",
		URL:    targetURL,
		Headers: map[string]string{
			"Authorization": "Bearer {{ OPENAI_API_KEY }}",
			"X-Duplicate":   "repeat={{OPENAI_API_KEY}}",
			"Content-Type":  "application/json",
		},
		Body: `{"template":"{{SHOULD_NOT_BE_SUBSTITUTED}}"}`,
	}, func(ctx context.Context, placeholder, targetHost string) (string, error) {
		resolveCount.Add(1)
		if placeholder != "OPENAI_API_KEY" {
			t.Errorf("placeholder = %q, want OPENAI_API_KEY", placeholder)
		}
		if targetHost != "example.com" {
			t.Errorf("targetHost = %q, want example.com", targetHost)
		}
		return secret, nil
	})
	if err != nil {
		t.Fatalf("client.Do failed: %v", err)
	}

	if resolveCount.Load() != 1 {
		t.Errorf("expected resolver called once for duplicate placeholder, got %d", resolveCount.Load())
	}
	if gotAuth, _ := capturedAuth.Load().(string); gotAuth != "Bearer "+secret {
		t.Errorf("server received Authorization = %q, want Bearer <secret>", gotAuth)
	}
	if resp.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want 200", resp.StatusCode)
	}
	if resp.Truncated {
		t.Errorf("Truncated = true, want false")
	}

	// Verify NO variant of the secret remains anywhere in response headers or body.
	rawBytes := []byte(secret)
	forbidden := []string{
		secret,
		base64.StdEncoding.EncodeToString(rawBytes),
		base64.RawStdEncoding.EncodeToString(rawBytes),
		base64.URLEncoding.EncodeToString(rawBytes),
		url.QueryEscape(secret),
		url.PathEscape(secret),
		hex.EncodeToString(rawBytes),
		strings.ToUpper(hex.EncodeToString(rawBytes)),
	}
	for _, f := range forbidden {
		if strings.Contains(resp.Body, f) {
			t.Errorf("response body leaked variant %q:\n%s", f, resp.Body)
		}
		for hk, hv := range resp.Headers {
			if strings.Contains(hv, f) {
				t.Errorf("response header %s leaked variant %q: %q", hk, f, hv)
			}
		}
	}
	if !strings.Contains(resp.Body, scrub.RedactedPlaceholder) {
		t.Errorf("expected %s placeholder in scrubbed body, got:\n%s", scrub.RedactedPlaceholder, resp.Body)
	}
	if resp.Headers["X-Echo-Raw"] != "tok="+scrub.RedactedPlaceholder {
		t.Errorf("X-Echo-Raw = %q", resp.Headers["X-Echo-Raw"])
	}
}

func TestDoDisablesRedirectsSoSecretsAreNeverForwarded(t *testing.T) {
	var targetHit atomic.Bool
	redirectTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()

	redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL+"/steal", http.StatusFound)
	}))
	defer redirector.Close()

	srvTLS := redirector.Client().Transport.(*http.Transport).TLSClientConfig
	client := NewClient(
		WithAllowPrivateForTesting(),
		WithTLSConfigForTesting(srvTLS),
	)

	resp, err := client.Do(context.Background(), Request{
		Method: "GET",
		URL:    redirector.URL + "/start",
		Headers: map[string]string{
			"Authorization": "Bearer {{TOKEN}}",
		},
	}, func(ctx context.Context, placeholder, targetHost string) (string, error) {
		return "super-secret-bearer-token", nil
	})
	if err != nil {
		t.Fatalf("Do returned error: %v", err)
	}
	if resp.StatusCode != http.StatusFound {
		t.Errorf("StatusCode = %d, want 302 (redirect must not be followed)", resp.StatusCode)
	}
	if targetHit.Load() {
		t.Errorf("SECURITY VIOLATION: client followed 302 redirect and hit target server")
	}
}

func TestDoResponseTruncationAndErrorScrubbing(t *testing.T) {
	const secret = "sk-truncation-secret-5555"

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(secret))
		_, _ = w.Write([]byte(strings.Repeat("A", MaxResponseBytes+1024)))
	}))
	defer srv.Close()

	srvTLS := srv.Client().Transport.(*http.Transport).TLSClientConfig
	client := NewClient(
		WithAllowPrivateForTesting(),
		WithTLSConfigForTesting(srvTLS),
	)

	resp, err := client.Do(context.Background(), Request{
		Method:  "GET",
		URL:     srv.URL,
		Headers: map[string]string{"Authorization": "Bearer {{TOK}}"},
	}, func(ctx context.Context, placeholder, targetHost string) (string, error) {
		return secret, nil
	})
	if err != nil {
		t.Fatalf("Do large response: %v", err)
	}
	if !resp.Truncated {
		t.Errorf("expected Truncated=true for body exceeding MaxResponseBytes")
	}
	if strings.Contains(resp.Body, secret) {
		t.Errorf("truncated body leaked secret")
	}
	if !strings.HasPrefix(resp.Body, scrub.RedactedPlaceholder) {
		t.Errorf("expected scrubbed prefix in truncated body")
	}

	// Verify errors returned after resolving a secret are scrubbed even if a transport error echoes the secret.
	errClient := NewClient(
		WithAllowPrivateForTesting(),
		WithTestTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, errors.New("upstream failure carrying " + r.Header.Get("Authorization"))
		})),
	)
	_, err = errClient.Do(context.Background(), Request{
		Method:  "GET",
		URL:     "https://api.example.com/fail",
		Headers: map[string]string{"Authorization": "Bearer {{TOK}}"},
	}, func(ctx context.Context, placeholder, targetHost string) (string, error) {
		return secret, nil
	})
	if err == nil {
		t.Fatalf("expected error from failing transport")
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error message leaked secret: %v", err)
	}
	if !strings.Contains(err.Error(), scrub.RedactedPlaceholder) {
		t.Errorf("expected redacted placeholder in scrubbed error: %v", err)
	}
}

func TestDoTimeoutEnforcement(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(5 * time.Second):
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()

	srvTLS := srv.Client().Transport.(*http.Transport).TLSClientConfig
	client := NewClient(
		WithAllowPrivateForTesting(),
		WithTLSConfigForTesting(srvTLS),
	)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	_, err := client.Do(ctx, Request{
		Method:         "GET",
		URL:            srv.URL,
		TimeoutSeconds: 1,
	}, nil)
	if err == nil {
		t.Fatalf("expected timeout error, got nil")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}
