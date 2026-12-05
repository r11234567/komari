package connectapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/komari-monitor/komari/database/enrollment"
	logger "github.com/komari-monitor/komari/utils/log"
	"github.com/r11234567/komari-proto/agenttransport"
	"github.com/r11234567/komari-proto/signatures"
)

const (
	refreshTransportDelegations = time.Minute
	transportDelegationLifetime = 5 * time.Minute
)

type transportPanelKey struct {
	base64  string
	expires time.Time
}

func startTransportDelegations(ctx context.Context, exchange *agenttransport.ExchangeServer, publish func(map[string]transportPanelKey)) error {
	active, err := enrollment.ActiveSigningKeyFor(signatures.MLDSA65)
	if err != nil {
		return err
	}
	clear(active.PrivateKey)
	refresh := func() error {
		keys, err := enrollment.TransportParentKeys()
		if err != nil {
			return err
		}
		now := time.Now()
		delegations := make([]agenttransport.Delegation, 0, len(keys))
		published := make(map[string]transportPanelKey, len(keys))
		for _, key := range keys {
			if key.NotBefore.After(now) || (key.NotAfter != nil && !now.Before(*key.NotAfter)) {
				continue
			}
			deadline := now.Add(transportDelegationLifetime)
			if key.NotAfter != nil && key.NotAfter.Before(deadline) {
				deadline = *key.NotAfter
			}
			public, err := base64.StdEncoding.DecodeString(key.PublicKey)
			if err != nil || signatures.PublicAlgorithm(public) != signatures.MLDSA65 {
				return fmt.Errorf("invalid public key for Agent transport delegation %s", key.KeyID)
			}
			signer, err := enrollment.LoadTransportParent(key)
			if err != nil {
				return err
			}
			delegation, err := exchange.Delegate(public, signer, deadline)
			if err != nil {
				return err
			}
			delegations = append(delegations, delegation)
			digest := sha256.Sum256(public)
			published[hex.EncodeToString(digest[:])] = transportPanelKey{base64: key.PublicKey, expires: deadline}
		}
		exchange.SetDelegations(delegations)
		publish(published)
		return nil
	}
	if err := refresh(); err != nil {
		return err
	}
	go func() {
		timer := time.NewTicker(refreshTransportDelegations)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				if err := refresh(); err != nil {
					logger.Warnf("agent-transport", "Could not renew transport delegations: %v", err)
				}
			}
		}
	}()
	return nil
}
