package agent

import "time"

// PresenceEvent describes a change in the node's aggregate transport presence.
type PresenceEvent struct {
	UUID   string
	Online bool
}

var presenceObservers = make(map[uint64]func(PresenceEvent))
var nextPresenceObserver uint64

// ObservePresence seeds an observer with currently online nodes before
// delivering transitions. The observer may only enqueue the event.
func ObservePresence(observer func(PresenceEvent)) func() {
	mu.Lock()
	defer mu.Unlock()
	nextPresenceObserver++
	id := nextPresenceObserver
	presenceObservers[id] = observer
	now := time.Now()
	for uuid := range connectedClients {
		observer(PresenceEvent{UUID: uuid, Online: true})
	}
	for uuid, presence := range presenceOnly {
		if connectedClients[uuid] == nil && presence.expire.After(now) {
			observer(PresenceEvent{UUID: uuid, Online: true})
		}
	}
	return func() {
		mu.Lock()
		delete(presenceObservers, id)
		mu.Unlock()
	}
}

func trackedPresenceLocked(uuid string) bool {
	_, present := presenceOnly[uuid]
	return connectedClients[uuid] != nil || present
}

func livePresenceLocked(uuid string) bool {
	return connectedClients[uuid] != nil || presenceOnly[uuid].expire.After(time.Now())
}

func publishPresenceLocked(uuid string, wasOnline bool) {
	if online := trackedPresenceLocked(uuid); online != wasOnline {
		for _, observer := range presenceObservers {
			observer(PresenceEvent{UUID: uuid, Online: online})
		}
	}
}
