package core

import "sync"

// EventTopic identifies decoupled engine events consumed by UI, watcher, and telemetry.
type EventTopic string

const (
	TopicStatusChanged   EventTopic = "status.changed"
	TopicPeersUpdated    EventTopic = "peers.updated"
	TopicProbeCompleted  EventTopic = "probe.completed"
	TopicConflictFound   EventTopic = "conflict.found"
	TopicV6PrefixChanged EventTopic = "v6.prefix_changed"
	TopicMatrixUpdated   EventTopic = "matrix.updated"
	TopicVIPSuggested    EventTopic = "vip.suggested"
)

// Event represents a typed message published over the internal EventBus.
type Event struct {
	Topic   EventTopic `json:"topic"`
	Payload any        `json:"payload"`
}

// EventBus provides non-blocking pub-sub decoupling between core components and UI.
type EventBus struct {
	mu   sync.RWMutex
	subs map[uint64]func(Event)
	next uint64
}

// NewEventBus creates a new EventBus.
func NewEventBus() *EventBus {
	return &EventBus{
		subs: make(map[uint64]func(Event)),
	}
}

// Subscribe registers a callback handler and returns an unsubscribe closure.
func (b *EventBus) Subscribe(fn func(Event)) func() {
	b.mu.Lock()
	b.next++
	id := b.next
	b.subs[id] = fn
	b.mu.Unlock()

	return func() {
		b.mu.Lock()
		delete(b.subs, id)
		b.mu.Unlock()
	}
}

// Publish dispatches an event synchronously to registered subscribers.
func (b *EventBus) Publish(ev Event) {
	b.mu.RLock()
	handlers := make([]func(Event), 0, len(b.subs))
	for _, fn := range b.subs {
		handlers = append(handlers, fn)
	}
	b.mu.RUnlock()

	for _, fn := range handlers {
		fn(ev)
	}
}
