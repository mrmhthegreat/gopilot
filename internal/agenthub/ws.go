package agenthub

// ws.go: the WebSocket upgrader and handler for the /agent endpoint on :8444.
//
// The Master runs this on the mTLS :8444 listener. Each Agent connects here
// over WSS with its client certificate. The handler:
//   1. Extracts the server UUID from the client cert's CommonName.
//   2. Checks the cert's serial against the revocation checker (C-11).
//   3. Registers the connection with the Hub.
//   4. Runs two goroutines: one reading from the Agent (Responses + Events),
//      one writing outbound Commands (and ping frames) to the Agent.
//   5. On disconnect, unregisters.

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/gorilla/websocket"
	"github.com/mrmhthegreat/gopilot/internal/proto"
)

// WSHandler is the /agent WebSocket handler.
type WSHandler struct {
	hub *Hub
	log *slog.Logger
}

var upgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	// The listener is mTLS: the TLS layer already requires and verifies a
	// client certificate chained to the internal CA, so an Origin check
	// would add no security. Returning true is intentional and safe in
	// this deployment.
	CheckOrigin: func(r *http.Request) bool { return true },
}

// WebSocket liveness / sizing constants (LEAK-1).
const (
	wsReadLimit  = 1 << 20          // 1 MiB max inbound message
	wsPongWait   = 90 * time.Second // close if no pong within this window
	wsPingPeriod = 30 * time.Second // send a ping this often
	wsWriteWait  = 10 * time.Second // per-write deadline
)

// NewWSHandler creates the /agent handler.
func NewWSHandler(hub *Hub, log *slog.Logger) *WSHandler {
	return &WSHandler{hub: hub, log: log}
}

// ServeHTTP handles a new Agent WebSocket connection.
func (h *WSHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Extract the server UUID from the client cert.
	if r.TLS == nil {
		http.Error(w, "TLS required", http.StatusBadRequest)
		return
	}
	serverUUID, err := serverUUIDFromCert(r.TLS)
	if err != nil {
		h.log.Error("agent connect: no client cert", "err", err)
		http.Error(w, "client certificate required", http.StatusUnauthorized)
		return
	}

	// C-11: refuse the upgrade if the peer cert's serial has been revoked.
	if serial, ok := certSerialFromTLS(r.TLS); ok {
		if h.hub.RevocationChecker(serial) {
			h.log.Warn("agent connect: revoked certificate", "server", serverUUID, "serial", serial)
			http.Error(w, "certificate revoked", http.StatusUnauthorized)
			return
		}
	}

	// Upgrade to WebSocket.
	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		h.log.Error("agent websocket upgrade", "server", serverUUID, "err", err)
		return
	}
	defer ws.Close()

	// LEAK-1: cap inbound message size and enforce a pong-based liveness
	// check. The pong handler resets the read deadline on every pong; if no
	// pong arrives within wsPongWait the next ReadMessage returns a
	// deadline error and we fall through to ws.Close().
	ws.SetReadLimit(wsReadLimit)
	ws.SetReadDeadline(time.Now().Add(wsPongWait))
	ws.SetPongHandler(func(string) error {
		ws.SetReadDeadline(time.Now().Add(wsPongWait))
		return nil
	})

	conn, err := h.hub.Register(serverUUID)
	if err != nil {
		h.log.Error("agent register", "server", serverUUID, "err", err)
		return
	}
	defer h.hub.unregisterConn(serverUUID, conn)

	// Writer goroutine: sends outbound Commands and periodic pings. All
	// writes carry a 10s deadline so a stuck peer can't hold the goroutine.
	go func() {
		// Closing the socket ends the read loop below, so a replaced,
		// revoked or write-stuck connection goes away immediately.
		defer ws.Close()
		pingTicker := time.NewTicker(wsPingPeriod)
		defer pingTicker.Stop()
		for {
			select {
			case payload := <-conn.Outbound():
				ws.SetWriteDeadline(time.Now().Add(wsWriteWait))
				if err := ws.WriteMessage(websocket.TextMessage, payload); err != nil {
					h.log.Error("agent write", "server", serverUUID, "err", err)
					return
				}
			case <-pingTicker.C:
				ws.SetWriteDeadline(time.Now().Add(wsWriteWait))
				if err := ws.WriteMessage(websocket.PingMessage, nil); err != nil {
					h.log.Debug("agent ping write failed", "server", serverUUID, "err", err)
					return
				}
			case <-conn.Context().Done():
				return
			}
		}
	}()

	// Reader: Responses and Events from the Agent.
	for {
		_, msg, err := ws.ReadMessage()
		if err != nil {
			h.log.Info("agent read closed", "server", serverUUID, "err", err)
			return
		}
		// Try to parse as Response first, then as Event.
		var resp proto.Response
		if err := json.Unmarshal(msg, &resp); err == nil && resp.CommandID != "" {
			if derr := h.hub.DeliverResponse(serverUUID, resp); derr != nil {
				h.log.Error("deliver response", "server", serverUUID, "err", derr)
			}
			continue
		}
		var evt proto.Event
		if err := json.Unmarshal(msg, &evt); err == nil && evt.Type != "" {
			h.handleEvent(serverUUID, evt)
			continue
		}
		h.log.Warn("agent: unparseable message", "server", serverUUID, "msg_len", len(msg))
	}
}

// handleEvent processes an Agent Event (heartbeat, metric, terminal output,
// etc.).
func (h *WSHandler) handleEvent(serverUUID string, evt proto.Event) {
	switch evt.Type {
	case "heartbeat":
		h.hub.RecordHeartbeat(serverUUID)
	case "terminal.output", "terminal.exit":
		// PTY output / session-exit pushed asynchronously by the
		// Agent's terminal actions (internal/agent/actions_terminal.go).
		// The router forwards it to the browser WebSocket registered
		// for this server; drop (with a debug log) when no router is
		// installed or no browser session is attached.
		if err := h.hub.DeliverTerminalOutput(serverUUID, evt); err != nil {
			h.log.Debug("terminal event not delivered",
				"server", serverUUID, "type", evt.Type, "err", err)
		}
	default:
		h.log.Debug("agent event", "server", serverUUID, "type", evt.Type)
	}
}

// serverUUIDFromCert extracts the CommonName (the server UUID) from the
// Agent's client certificate.
func serverUUIDFromCert(tlsState *tls.ConnectionState) (string, error) {
	if len(tlsState.PeerCertificates) == 0 {
		return "", errNoClientCert
	}
	cert := tlsState.PeerCertificates[0]
	if cert.Subject.CommonName == "" {
		return "", errNoCommonName
	}
	// Sanity-check that it's a valid-looking UUID-ish string. We don't
	// strictly require RFC 4122 format; we just require non-empty and
	// reasonable length.
	if len(cert.Subject.CommonName) > 128 {
		return "", errCommonNameTooLong
	}
	return cert.Subject.CommonName, nil
}

// certSerialFromTLS returns the leaf peer certificate's serial number as a
// lowercase hex string. Returns ok=false when no peer cert is present.
// Used by ServeHTTP for the C-11 revocation check.
func certSerialFromTLS(tlsState *tls.ConnectionState) (string, bool) {
	if len(tlsState.PeerCertificates) == 0 {
		return "", false
	}
	return tlsState.PeerCertificates[0].SerialNumber.Text(16), true
}

// VerifyCertChain verifies the peer certificate chains to the internal CA.
// Returns the leaf cert for further inspection.
func VerifyCertChain(tlsState *tls.ConnectionState, caPool *x509.CertPool) (*x509.Certificate, error) {
	if len(tlsState.PeerCertificates) == 0 {
		return nil, errNoClientCert
	}
	leaf := tlsState.PeerCertificates[0]
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:     caPool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return nil, err
	}
	return leaf, nil
}

var (
	errNoClientCert      = errStr("no client certificate")
	errNoCommonName      = errStr("client cert has no CommonName")
	errCommonNameTooLong = errStr("client cert CommonName too long")
)

type errStr string

func (e errStr) Error() string { return string(e) }

// SetWriteTimeout helper for tests.
func SetWriteTimeout(ws *websocket.Conn, d time.Duration) { ws.SetWriteDeadline(time.Now().Add(d)) }
