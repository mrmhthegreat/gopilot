package notify

// bus.go: in-memory publish/subscribe event bus for live UI notifications.
//
// The /ws/notifications endpoint used to send only a 30-second heartbeat —
// no real event ever reached the browser. This bus is the real thing: the
// scheduler (alerts, SSL renewals, cron/backup runs), the agenthub (server
// online/offline), and the deploy pipeline publish Events; the WebSocket
// handler subscribes and streams them to every connected browser.
//
// Delivery semantics: best-effort. Each subscriber has a buffered channel;
// a slow subscriber loses events rather than blocking the publisher (the
// UI treats the feed as informational — the durable record lives in the
// alerts table, audit journal, and deployments table).

import (
	"sync"
	"time"
)

// Event types published on the bus.
const (
	EventAlertCreated    = "alert.created"
	EventServerOnline    = "server.online"
	EventServerOffline   = "server.offline"
	EventDeployStatus    = "deploy.status"
	EventBackupCompleted = "backup.completed"
	EventKeepaliveRan    = "keepalive.ran"
	EventCronRan         = "cron.ran"
	EventSSLRenewed      = "ssl.renewed"
	EventSSLRenewFailed  = "ssl.renew_failed"
	EventScheduledSSL    = "ssl.expiring"
)

// Event is one live notification.
type Event struct {
	Type       string `json:"type"`
	ServerID   int64  `json:"server_id,omitempty"`
	ServerName string `json:"server_name,omitempty"`
	Message    string `json:"message"`
	Severity   string `json:"severity,omitempty"` // info | warning | critical
	TS         int64  `json:"ts"`
}

// Bus is the pub/sub hub. Safe for concurrent use.
type Bus struct {
	mu     sync.Mutex
	subs   map[uint64]chan Event
	nextID uint64
}

// NewBus creates a Bus with no subscribers.
func NewBus() *Bus {
	return &Bus{subs: make(map[uint64]chan Event)}
}

// Subscribe registers a subscriber with a buffer of `size` events. Returns
// the event channel and a cancel function that must be called to release
// the subscriber when the consumer goes away.
func (b *Bus) Subscribe(size int) (<-chan Event, func()) {
	if size <= 0 {
		size = 64
	}
	ch := make(chan Event, size)
	b.mu.Lock()
	b.nextID++
	id := b.nextID
	b.subs[id] = ch
	b.mu.Unlock()
	cancel := func() {
		b.mu.Lock()
		if _, ok := b.subs[id]; ok {
			delete(b.subs, id)
			close(ch)
		}
		b.mu.Unlock()
	}
	return ch, cancel
}

// Publish fans an event out to all subscribers (non-blocking: a full
// subscriber buffer drops the event for THAT subscriber only).
func (b *Bus) Publish(e Event) {
	if e.TS == 0 {
		e.TS = time.Now().Unix()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, ch := range b.subs {
		select {
		case ch <- e:
		default: // subscriber too slow; drop rather than block
		}
	}
}

// Subscribers returns the current subscriber count (metrics/debug).
func (b *Bus) Subscribers() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.subs)
}
