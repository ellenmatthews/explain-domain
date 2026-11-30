package target

import (
	"strings"
	"testing"
)

func TestNormalise(t *testing.T) {
	tests := []struct {
		in   string
		want Domain
	}{
		{"example.com", "example.com"},
		{"  Example.COM  ", "example.com"},
		{"example.com.", "example.com"},
		{"https://example.com", "example.com"},
		{"https://Example.com/path?q=1#top", "example.com"},
		{"http://user:pass@example.com:8080/", "example.com"},
		{"example.com:443", "example.com"},
		{"example.com/path", "example.com"},
		{"www.example.com", "www.example.com"},
		{"bücher.example", "xn--bcher-kva.example"},
		{"xn--bcher-kva.example", "xn--bcher-kva.example"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := Normalise(tt.in)
			if err != nil {
				t.Fatalf("Normalise(%q) error: %v", tt.in, err)
			}
			if got != tt.want {
				t.Errorf("Normalise(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestNormaliseErrors(t *testing.T) {
	tests := []struct {
		in      string
		wantErr string
	}{
		{"", "no domain given"},
		{"   ", "no domain given"},
		{"https://", "no domain found"},
		{"192.0.2.1", "IP address"},
		{"https://[2001:db8::1]:443/", "IP address"},
		{"localhost", "full domain name"},
		{"exa mple.com", "valid domain name"},
		{"under_score.example.com", "valid domain name"},
		{"-bad.example.com", "valid domain name"},
		{strings.Repeat("a.", 127) + "com", "longer than"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			_, err := Normalise(tt.in)
			if err == nil {
				t.Fatalf("Normalise(%q) succeeded, want error containing %q", tt.in, tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Normalise(%q) error = %q, want it to contain %q", tt.in, err, tt.wantErr)
			}
		})
	}
}

func TestWWW(t *testing.T) {
	if got := Domain("example.com").WWW(); got != "www.example.com" {
		t.Errorf("WWW() = %q, want www.example.com", got)
	}
}
