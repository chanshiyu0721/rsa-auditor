package demo

import (
	"crypto/tls"
	"net/http"
)

// Public TLS ingress policy for a long-lived confidential archive service.
func publicTLSEdge() *http.Server {
	return &http.Server{
		Addr: "0.0.0.0:443",
		TLSConfig: &tls.Config{
			CurvePreferences: []tls.CurveID{tls.CurveP256},
			MinVersion: tls.VersionTLS12,
		},
	}
}
