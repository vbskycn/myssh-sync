package hub

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/vbskycn/myssh-sync/internal/crypto"
)

const (
	writeWait      = 10 * time.Second
	pongWait       = 60 * time.Second
	pingPeriod     = (pongWait * 9) / 10
	maxMessageSize = 512
	ticketTTL      = 30 * time.Second
)

type EventMessage struct {
	Type       string `json:"type"` // "SYNC_UPDATED" | "SESSION_REVOKED"
	Version    int64  `json:"version,omitempty"`
	DeviceID   string `json:"device_id,omitempty"`
	DeviceName string `json:"device_name,omitempty"`
}

type Client struct {
	hub      *Hub
	userID   string
	deviceID string
	conn     *websocket.Conn
	send     chan []byte
}

type wsTicket struct {
	UserID    string
	DeviceID  string
	ExpiresAt time.Time
}

// Hub 按 user_id 隔离实时推送房间，防止跨账号广播，并内置一次性短效 WS Ticket。
type Hub struct {
	mu      sync.Mutex
	rooms   map[string]map[*Client]bool
	tickets map[string]wsTicket
}

func New() *Hub {
	return &Hub{
		rooms:   make(map[string]map[*Client]bool),
		tickets: make(map[string]wsTicket),
	}
}

// IssueTicket 签发 30 秒单次有效 WS 握手票据，避免在 URL 查询串暴露长效令牌。
func (h *Hub) IssueTicket(userID, deviceID string) (string, error) {
	token, err := crypto.RandomHex(24)
	if err != nil {
		return "", err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	for k, v := range h.tickets {
		if now.After(v.ExpiresAt) {
			delete(h.tickets, k)
		}
	}
	h.tickets[token] = wsTicket{
		UserID:    userID,
		DeviceID:  deviceID,
		ExpiresAt: now.Add(ticketTTL),
	}
	return token, nil
}

// ConsumeTicket 校验并立即销毁一次性 WS 票据。
func (h *Hub) ConsumeTicket(token string) (userID, deviceID string, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	t, exists := h.tickets[token]
	if !exists {
		return "", "", false
	}
	delete(h.tickets, token)
	if time.Now().After(t.ExpiresAt) {
		return "", "", false
	}
	return t.UserID, t.DeviceID, true
}

func (h *Hub) RegisterClient(userID, deviceID string, conn *websocket.Conn) *Client {
	c := &Client{
		hub:      h,
		userID:   userID,
		deviceID: deviceID,
		conn:     conn,
		send:     make(chan []byte, 16),
	}
	h.mu.Lock()
	if h.rooms[userID] == nil {
		h.rooms[userID] = make(map[*Client]bool)
	}
	h.rooms[userID][c] = true
	h.mu.Unlock()
	return c
}

func (h *Hub) unregister(c *Client) {
	h.mu.Lock()
	defer h.mu.Unlock()
	room := h.rooms[c.userID]
	if room != nil {
		if _, ok := room[c]; ok {
			delete(room, c)
			close(c.send)
			if len(room) == 0 {
				delete(h.rooms, c.userID)
			}
		}
	}
}

// BroadcastToUser 仅向同一账号下的在线设备广播同步事件。
func (h *Hub) BroadcastToUser(userID string, msg EventMessage) {
	data, err := json.Marshal(msg)
	if err != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	room := h.rooms[userID]
	for c := range room {
		select {
		case c.send <- data:
		default:
			delete(room, c)
			close(c.send)
		}
	}
	if len(room) == 0 {
		delete(h.rooms, userID)
	}
}

// DisconnectDevice 强制断开指定账号下的某台设备连接。
func (h *Hub) DisconnectDevice(userID, deviceID string) {
	h.mu.Lock()
	var targets []*Client
	for c := range h.rooms[userID] {
		if deviceID == "" || c.deviceID == deviceID {
			targets = append(targets, c)
		}
	}
	h.mu.Unlock()

	data, _ := json.Marshal(EventMessage{Type: "SESSION_REVOKED", DeviceID: deviceID})
	for _, c := range targets {
		_ = c.conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "session revoked"), time.Now().Add(time.Second))
		select {
		case c.send <- data:
		default:
		}
		_ = c.conn.Close()
	}
}

func (h *Hub) ActiveConnections() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	total := 0
	for _, room := range h.rooms {
		total += len(room)
	}
	return total
}

func (h *Hub) ActiveConnectionsForUser(userID string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.rooms[userID])
}

func (c *Client) ReadPump() {
	defer func() {
		c.hub.unregister(c)
		_ = c.conn.Close()
	}()
	c.conn.SetReadLimit(maxMessageSize)
	_ = c.conn.SetReadDeadline(time.Now().Add(pongWait))
	c.conn.SetPongHandler(func(string) error {
		_ = c.conn.SetReadDeadline(time.Now().Add(pongWait))
		return nil
	})
	for {
		if _, _, err := c.conn.ReadMessage(); err != nil {
			break
		}
	}
}

func (c *Client) WritePump() {
	ticker := time.NewTicker(pingPeriod)
	defer func() {
		ticker.Stop()
		_ = c.conn.Close()
	}()
	for {
		select {
		case msg, ok := <-c.send:
			_ = c.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if !ok {
				_ = c.conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}
			if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		case <-ticker.C:
			_ = c.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}
