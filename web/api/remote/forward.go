package remote

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/komari-monitor/komari/database/auditlog"
	"github.com/komari-monitor/komari/web/connection"
)

func forwardSession(session *remoteSession) {
	session.mu.Lock()
	browser := session.Browser
	agent := session.Agent
	startedAt := session.StartedAt
	session.mu.Unlock()
	if browser == nil || agent == nil {
		deleteSession(session.ID)
		return
	}
	auditlog.Log(session.RequesterIP, session.UserUUID, "established remote session, client:"+session.UUID, "terminal")
	errCh := make(chan error, 2)
	setAlive := func(conn *connection.SafeConn, browserHop bool) {
		_ = conn.SetReadDeadline(time.Now().Add(remoteIdleTimeout))
		conn.SetPongHandler(func(string) error {
			now := time.Now()
			session.recordHopTraffic(browserHop, now)
			return conn.SetReadDeadline(now.Add(remoteIdleTimeout))
		})
	}
	setAlive(browser, true)
	setAlive(agent, false)
	forward := func(source, target *connection.SafeConn, auditFileWrites bool, browserSource bool) {
		for {
			messageType, data, err := source.ReadMessage()
			if err == nil {
				now := time.Now()
				session.recordHopTraffic(browserSource, now)
				_ = source.SetReadDeadline(now.Add(remoteIdleTimeout))
				if browserSource && isRemoteHeartbeat(messageType, data) {
					continue
				}
				if auditFileWrites {
					if detail := fileOperationAuditDetail(data); detail != "" {
						auditlog.Log(session.RequesterIP, session.UserUUID, "remote file operation requested, client:"+session.UUID+", "+detail, "warn")
					}
				}
				err = target.WriteMessage(messageType, data)
				if err == nil {
					session.recordHopTraffic(!browserSource, now)
				}
			}
			if err != nil {
				select {
				case errCh <- err:
				default:
				}
				return
			}
		}
	}
	go forward(browser, agent, true, true)
	go forward(agent, browser, false, false)
	timer := time.NewTimer(remoteMaxDuration)
	pingTicker := time.NewTicker(remotePingInterval)
	defer pingTicker.Stop()
	waiting := true
	for waiting {
		select {
		case <-errCh:
			waiting = false
		case <-timer.C:
			waiting = false
		case now := <-pingTicker.C:
			if !session.hopHasRecentTraffic(true, now) {
				if err := writeRemotePing(browser, now); pingWriteErrorEndsSession(err) {
					waiting = false
					continue
				}
			}
			if !session.hopHasRecentTraffic(false, now) {
				if err := writeRemotePing(agent, now); pingWriteErrorEndsSession(err) {
					waiting = false
				}
			}
		}
	}
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	deleteSession(session.ID)
	auditlog.Log(session.RequesterIP, session.UserUUID, "disconnected remote session, client:"+session.UUID+", duration:"+time.Since(startedAt).String(), "terminal")
}

func isRemoteHeartbeat(messageType int, data []byte) bool {
	if messageType != websocket.TextMessage {
		return false
	}
	var message struct {
		Type string `json:"type"`
	}
	return json.Unmarshal(data, &message) == nil && message.Type == "heartbeat"
}

func fileOperationAuditDetail(data []byte) string {
	var request struct {
		Type        string `json:"type"`
		Path        string `json:"path"`
		Destination string `json:"destination"`
	}
	if json.Unmarshal(data, &request) != nil {
		return ""
	}
	switch request.Type {
	case "file.create", "file.mkdir", "file.copy", "file.delete", "file.rename", "file.upload.start":
	default:
		return ""
	}
	detail := "operation:" + request.Type + ", path:" + sanitizeAuditPath(request.Path)
	if request.Destination != "" {
		detail += ", destination:" + sanitizeAuditPath(request.Destination)
	}
	return detail
}

func sanitizeAuditPath(value string) string {
	value = strings.Map(func(character rune) rune {
		if character < 0x20 || character == 0x7f {
			return ' '
		}
		return character
	}, strings.TrimSpace(value))
	const maxLength = 320
	characters := []rune(value)
	if len(characters) > maxLength {
		value = string(characters[:maxLength]) + "..."
	}
	return value
}
