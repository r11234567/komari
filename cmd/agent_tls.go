package cmd

import (
	"crypto/tls"
	"net/http"
	"os"
	"time"

	"github.com/r11234567/komari-proto/agenttransport"
)

func loadAgentTLSConfig() (*tls.Config, error) {
	return agenttransport.LoadServerConfig(os.Getenv("KOMARI_AGENT_PQ_CERT"), os.Getenv("KOMARI_AGENT_PQ_KEY"))
}

func newAgentTLSServer(addr string, handler http.Handler, cfg *tls.Config) *http.Server {
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         cfg,
		Protocols:         protocols,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams: 128,
			SendPingTimeout:      time.Minute,
			PingTimeout:          15 * time.Second,
		},
	}
}
