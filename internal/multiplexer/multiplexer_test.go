package multiplexer

import (
	"testing"
)

func TestExtractHTTPHost(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "simple host",
			input: "GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
			want:  "app.example.com",
		},
		{
			name:  "host with port",
			input: "GET / HTTP/1.1\r\nHost: api.example.com:8080\r\n\r\n",
			want:  "api.example.com",
		},
		{
			name:  "case insensitive",
			input: "GET / HTTP/1.1\r\nHOST: admin.example.com\r\n\r\n",
			want:  "admin.example.com",
		},
		{
			name:  "no host header",
			input: "GET / HTTP/1.1\r\n\r\n",
			want:  "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractHTTPHost([]byte(tt.input))
			if got != tt.want {
				t.Errorf("extractHTTPHost() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestMatchHost(t *testing.T) {
	tests := []struct {
		pattern string
		host    string
		want    bool
	}{
		{"app.example.com", "app.example.com", true},
		{"app.example.com", "other.example.com", false},
		{"*.example.com", "app.example.com", true},
		{"*.example.com", "api.example.com", true},
		{"*.example.com", "example.com", false},
		{"*.example.com", "sub.other.com", false},
	}

	for _, tt := range tests {
		t.Run(tt.pattern+"/"+tt.host, func(t *testing.T) {
			got := matchHost(tt.pattern, tt.host)
			if got != tt.want {
				t.Errorf("matchHost(%q, %q) = %v, want %v", tt.pattern, tt.host, got, tt.want)
			}
		})
	}
}

func TestExtractSNI(t *testing.T) {
	// Non-TLS data should return empty string
	got := extractSNI([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n"))
	if got != "" {
		t.Errorf("extractSNI on HTTP data = %q, want empty", got)
	}

	// Too-short TLS data should not panic
	got = extractSNI([]byte{0x16, 0x03, 0x03, 0x00, 0x01, 0x01})
	if got != "" {
		t.Errorf("extractSNI on short TLS data = %q, want empty", got)
	}
}
