package scrub

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
)

// RedactedPlaceholder replaces any matched secret or encoded variant in output.
const RedactedPlaceholder = "[REDACTED:1PASSWORD]"

const minSecretLen = 4

// Scrubber redacts raw secrets and common encoded variants from strings and byte slices.
// A Scrubber is safe for concurrent use by multiple goroutines after creation.
type Scrubber struct {
	replacer *strings.Replacer
}

// New constructs a Scrubber for the given secrets.
// Empty strings and secrets shorter than 4 bytes are ignored to prevent false-positive corruption.
func New(secrets []string) *Scrubber {
	seen := make(map[string]struct{})
	add := func(v string) {
		if len(v) < minSecretLen {
			return
		}
		seen[v] = struct{}{}
	}

	for _, secret := range secrets {
		if len(secret) < minSecretLen {
			continue
		}

		// 1. Raw secret.
		add(secret)

		// 2. Base64 variants.
		rawBytes := []byte(secret)
		add(base64.StdEncoding.EncodeToString(rawBytes))
		add(base64.RawStdEncoding.EncodeToString(rawBytes))
		add(base64.URLEncoding.EncodeToString(rawBytes))
		add(base64.RawURLEncoding.EncodeToString(rawBytes))

		// 3. URL query and path encodings (plus lowercase %xx variant).
		qEsc := url.QueryEscape(secret)
		add(qEsc)
		add(lowercasePercentHex(qEsc))

		pEsc := url.PathEscape(secret)
		add(pEsc)
		add(lowercasePercentHex(pEsc))

		// 4. Lowercase and uppercase hex encodings.
		hexLower := hex.EncodeToString(rawBytes)
		add(hexLower)
		add(strings.ToUpper(hexLower))

		// 5. JSON-escaped string (both standard json.Marshal and non-HTML-escaped JSON).
		if encoded, err := json.Marshal(secret); err == nil && len(encoded) >= 2 {
			add(string(encoded[1 : len(encoded)-1]))
		}
		if encoded, err := marshalJSONNoHTML(secret); err == nil && len(encoded) >= 2 {
			add(string(encoded[1 : len(encoded)-1]))
		}
	}

	if len(seen) == 0 {
		return &Scrubber{}
	}

	variants := make([]string, 0, len(seen))
	for v := range seen {
		variants = append(variants, v)
	}

	// Sort longest-first (with deterministic tie-breaker) so shorter substrings
	// never preempt longer matches in strings.NewReplacer.
	sort.Slice(variants, func(i, j int) bool {
		if len(variants[i]) != len(variants[j]) {
			return len(variants[i]) > len(variants[j])
		}
		return variants[i] < variants[j]
	})

	pairs := make([]string, 0, len(variants)*2)
	for _, v := range variants {
		pairs = append(pairs, v, RedactedPlaceholder)
	}

	return &Scrubber{
		replacer: strings.NewReplacer(pairs...),
	}
}

// Scrub replaces all tracked secret variants in input with RedactedPlaceholder.
func (s *Scrubber) Scrub(input string) string {
	if s == nil || s.replacer == nil || input == "" {
		return input
	}
	return s.replacer.Replace(input)
}

// ScrubBytes replaces all tracked secret variants in input with RedactedPlaceholder.
func (s *Scrubber) ScrubBytes(input []byte) []byte {
	if input == nil {
		return nil
	}
	if len(input) == 0 {
		return []byte{}
	}
	if s == nil || s.replacer == nil {
		out := make([]byte, len(input))
		copy(out, input)
		return out
	}
	return []byte(s.replacer.Replace(string(input)))
}

func marshalJSONNoHTML(s string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func lowercasePercentHex(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	b := []byte(s)
	changed := false
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' && isUpperHex(b[i+1]) {
			b[i+1] += 'a' - 'A'
			changed = true
		}
		if b[i] == '%' && isUpperHex(b[i+2]) {
			b[i+2] += 'a' - 'A'
			changed = true
		}
	}
	if !changed {
		return s
	}
	return string(b)
}

func isUpperHex(c byte) bool {
	return c >= 'A' && c <= 'F'
}
