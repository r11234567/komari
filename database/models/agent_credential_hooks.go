package models

import (
	"sync"

	"gorm.io/gorm"
)

var (
	agentCredentialChangeHooksMu sync.Mutex
	agentCredentialChangeHooks   []func(clientUUID string)
)

// RegisterAgentCredentialChangeHook registers a callback invoked after any
// GORM create, update, or delete on AgentCredential. An empty clientUUID means
// the caller used a predicate update/delete and caches should clear broadly.
func RegisterAgentCredentialChangeHook(fn func(clientUUID string)) {
	if fn == nil {
		return
	}
	agentCredentialChangeHooksMu.Lock()
	agentCredentialChangeHooks = append(agentCredentialChangeHooks, fn)
	agentCredentialChangeHooksMu.Unlock()
}

func notifyAgentCredentialChanged(clientUUID string) {
	agentCredentialChangeHooksMu.Lock()
	hooks := append([]func(string){}, agentCredentialChangeHooks...)
	agentCredentialChangeHooksMu.Unlock()
	for _, fn := range hooks {
		fn(clientUUID)
	}
}

func (a *AgentCredential) AfterCreate(*gorm.DB) error {
	notifyAgentCredentialChanged(a.Client)
	return nil
}

func (a *AgentCredential) AfterUpdate(*gorm.DB) error {
	notifyAgentCredentialChanged(a.Client)
	return nil
}

func (a *AgentCredential) AfterDelete(*gorm.DB) error {
	notifyAgentCredentialChanged(a.Client)
	return nil
}
