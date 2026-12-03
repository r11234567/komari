package messageSender

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/rpc"
)

// BindLegacyNotification accepts both the official event envelope and the
// flat event accepted by older panels. Callers enforce their own permissions.
func BindLegacyNotification(req *rpc.JsonRpcRequest) (models.EventMessage, error) {
	var envelope struct {
		Event json.RawMessage `json:"event"`
	}
	invalid := errors.New("Invalid notification parameters: expected {event: {...}} or a flat event object")
	if err := req.BindParams(&envelope); err != nil {
		return models.EventMessage{}, invalid
	}
	var event models.EventMessage
	raw := bytes.TrimSpace(envelope.Event)
	if len(raw) > 0 && raw[0] == '{' {
		if err := json.Unmarshal(raw, &event); err != nil {
			return models.EventMessage{}, invalid
		}
	} else if err := req.BindParams(&event); err != nil {
		return models.EventMessage{}, invalid
	}
	if strings.TrimSpace(event.Event) == "" {
		return models.EventMessage{}, errors.New("Notification event name is required")
	}
	if event.Kind == "" {
		event.Kind = KindForEvent(event.Event)
	}
	return event, nil
}
