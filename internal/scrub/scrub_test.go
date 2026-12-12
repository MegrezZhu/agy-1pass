package scrub

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestScrubAllVariants(t *testing.T) {
	// Include characters that exercise base64 padding, URL encoding, hex, and JSON escaping.
	secret := `sk-live/a+b=c&d<e>"f\g` + "\n" + `end!`
	s := New([]string{secret})

	rawBytes := []byte(secret)
	jsonStd, err := json.Marshal(secret)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	jsonNoHTML, err := marshalJSONNoHTML(secret)
	if err != nil {
		t.Fatalf("marshalJSONNoHTML: %v", err)
	}

	variants := []struct {
		name  string
		value string
	}{
		{"raw", secret},
		{"base64_std", base64.StdEncoding.EncodeToString(rawBytes)},
		{"base64_raw_std", base64.RawStdEncoding.EncodeToString(rawBytes)},
		{"base64_url", base64.URLEncoding.EncodeToString(rawBytes)},
		{"base64_raw_url", base64.RawURLEncoding.EncodeToString(rawBytes)},
		{"url_query", url.QueryEscape(secret)},
		{"url_query_lower_pct", lowercasePercentHex(url.QueryEscape(secret))},
		{"url_path", url.PathEscape(secret)},
		{"url_path_lower_pct", lowercasePercentHex(url.PathEscape(secret))},
		{"hex_lower", hex.EncodeToString(rawBytes)},
		{"hex_upper", strings.ToUpper(hex.EncodeToString(rawBytes))},
		{"json_std", string(jsonStd[1 : len(jsonStd)-1])},
		{"json_no_html", string(jsonNoHTML[1 : len(jsonNoHTML)-1])},
	}

	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			input := "prefix:" + tc.value + ":suffix"
			got := s.Scrub(input)
			want := "prefix:" + RedactedPlaceholder + ":suffix"
			if got != want {
				t.Errorf("Scrub(%s) = %q, want %q", tc.name, got, want)
			}

			gotBytes := s.ScrubBytes([]byte(input))
			if string(gotBytes) != want {
				t.Errorf("ScrubBytes(%s) = %q, want %q", tc.name, string(gotBytes), want)
			}
		})
	}
}

func TestScrubOverlappingAndSubstringSecrets(t *testing.T) {
	// Pass shorter secret BEFORE longer secret to ensure longest-first sorting
	// prevents the substring from breaking the longer match.
	s := New([]string{"secret", "secret_token_prod", "token", "my_secret_token_prod_v2"})

	tests := []struct {
		input string
		want  string
	}{
		{"secret_token_prod", RedactedPlaceholder},
		{"my_secret_token_prod_v2", RedactedPlaceholder},
		{"val=secret_token_prod&next=secret", "val=" + RedactedPlaceholder + "&next=" + RedactedPlaceholder},
		{"only token here", "only " + RedactedPlaceholder + " here"},
	}

	for _, tc := range tests {
		if got := s.Scrub(tc.input); got != tc.want {
			t.Errorf("Scrub(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestScrubIgnoresShortAndEmptySecrets(t *testing.T) {
	s := New([]string{"", "a", "ab", "abc"})
	input := "a ab abc abcd"
	if got := s.Scrub(input); got != input {
		t.Errorf("short secrets should be ignored: got %q, want %q", got, input)
	}
	if got := s.ScrubBytes([]byte(input)); string(got) != input {
		t.Errorf("ScrubBytes short secrets: got %q, want %q", string(got), input)
	}

	// Exactly 4 bytes must be scrubbed.
	s4 := New([]string{"abcd"})
	if got := s4.Scrub("xxabcdyy"); got != "xx"+RedactedPlaceholder+"yy" {
		t.Errorf("4-byte secret should be scrubbed: got %q", got)
	}
}

func TestScrubEmptyAndNilInputs(t *testing.T) {
	var nilScrubber *Scrubber
	if got := nilScrubber.Scrub("hello"); got != "hello" {
		t.Errorf("nil Scrubber.Scrub = %q", got)
	}
	if got := nilScrubber.ScrubBytes([]byte("hello")); string(got) != "hello" {
		t.Errorf("nil Scrubber.ScrubBytes = %q", string(got))
	}

	s := New([]string{"supersecretvalue"})
	if got := s.Scrub(""); got != "" {
		t.Errorf("empty string = %q", got)
	}
	if got := s.ScrubBytes(nil); got != nil {
		t.Errorf("nil bytes = %v, want nil", got)
	}
	if got := s.ScrubBytes([]byte{}); got == nil || len(got) != 0 {
		t.Errorf("empty bytes = %v, want empty non-nil slice", got)
	}
}

func TestScrubBytesDoesNotMutateInputAndPreservesBinary(t *testing.T) {
	secret := "top-secret-key-99"
	s := New([]string{secret})

	orig := []byte{0x00, 0xff, 0xfe}
	orig = append(orig, []byte(secret)...)
	orig = append(orig, 0x80, 0x81)
	snapshot := append([]byte(nil), orig...)

	got := s.ScrubBytes(orig)
	if !bytes.Equal(orig, snapshot) {
		t.Fatalf("ScrubBytes mutated caller slice")
	}

	want := []byte{0x00, 0xff, 0xfe}
	want = append(want, []byte(RedactedPlaceholder)...)
	want = append(want, 0x80, 0x81)
	if !bytes.Equal(got, want) {
		t.Errorf("binary ScrubBytes mismatch:\ngot:  %x\nwant: %x", got, want)
	}
}

func TestScrubSecretSubstringOfPlaceholderDoesNotDoubleCorrupt(t *testing.T) {
	s := New([]string{"REDACTED", "1PASSWORD"})
	got := s.Scrub("msg REDACTED and 1PASSWORD end")
	want := "msg " + RedactedPlaceholder + " and " + RedactedPlaceholder + " end"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
