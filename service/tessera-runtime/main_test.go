package main

import (
	"crypto/tls"
	"net/http/httptest"
	"testing"
)

func TestRuntimeCheckpointURL(t *testing.T) {
	request := httptest.NewRequest("POST", "http://tessera-runtime:2024/v1/entries", nil)
	request.Host = "tessera-runtime:2024"
	if got := runtimeCheckpointURL(env{}, request, "0.0.0.0:2024"); got != "http://tessera-runtime:2024/checkpoint" {
		t.Fatalf("request-host fallback = %q", got)
	}
	if got := runtimeCheckpointURL(env{publicURL: "https://tessera.example.test/base/"}, request, "0.0.0.0:2024"); got != "https://tessera.example.test/base/checkpoint" {
		t.Fatalf("configured public URL = %q", got)
	}
	if got := runtimeCheckpointURL(env{publicURL: "https://tessera.example.test"}, request, "0.0.0.0:2024"); got != "https://tessera.example.test/checkpoint" {
		t.Fatalf("configured public URL without slash = %q", got)
	}
	request.TLS = &tls.ConnectionState{}
	if got := runtimeCheckpointURL(env{}, request, "0.0.0.0:2024"); got != "https://tessera-runtime:2024/checkpoint" {
		t.Fatalf("TLS fallback = %q", got)
	}
	request.Host = ""
	request.TLS = nil
	if got := runtimeCheckpointURL(env{}, request, "0.0.0.0:2024"); got != "http://0.0.0.0:2024/checkpoint" {
		t.Fatalf("listen address fallback = %q", got)
	}
}
