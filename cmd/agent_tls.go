package cmd

import (
	"crypto/tls"
	"errors"
	"net/http"
	"os"
	"sync"
	"time"

	logger "github.com/komari-monitor/komari/utils/log"
	"github.com/r11234567/komari-proto/agenttransport"
)

func loadAgentTLSConfig() (*tls.Config, error) {
	return agentTLSConfig(os.Getenv("KOMARI_AGENT_PQ_CERT"), os.Getenv("KOMARI_AGENT_PQ_KEY"), 5*time.Second)
}

func agentTLSConfig(certPath, keyPath string, reloadInterval time.Duration) (*tls.Config, error) {
	cfg, err := agenttransport.LoadServerConfig(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	current := &cfg.Certificates[0]
	cfg.Certificates = nil
	var mu sync.Mutex
	var nextCheck time.Time
	var lastFailure string
	cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		now := time.Now()
		if now.Before(nextCheck) {
			return current, nil
		}
		nextCheck = now.Add(reloadInterval)
		candidate, err := agenttransport.LoadServerCertificate(certPath, keyPath)
		if err == nil && (now.Before(candidate.Leaf.NotBefore) || !now.Before(candidate.Leaf.NotAfter)) {
			err = errors.New("Agent TLS leaf certificate is outside its validity period")
		}
		if err != nil {
			if failure := err.Error(); failure != lastFailure {
				logger.Warnf("agent-tls", "Certificate reload failed, retaining the last validated certificate: %v", err)
				lastFailure = failure
			}
		} else {
			current = candidate
			lastFailure = ""
		}
		return current, nil
	}
	return cfg, nil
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
			SendPingTimeout:      30 * time.Second,
			PingTimeout:          15 * time.Second,
		},
	}
}
