package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/utils"
)

// 广播消息结构
type SyslogMessage struct {
	Type string           `json:"type"`
	Data base.SyslogEntry `json:"data"`
}

var syslogUpgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 4096,
	CheckOrigin: func(r *http.Request) bool {
		origin := r.Header.Get("Origin")
		if origin == "" {
			return true
		}
		u, err := url.Parse(origin)
		if err != nil || u.User != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return false
		}
		if !strings.EqualFold(u.Host, r.Host) {
			return false
		}
		return (u.Scheme == "https" && utils.IsTLS(r)) || (u.Scheme == "http" && !utils.IsTLS(r))
	},
}

// 单个 WebSocket 客户端连接
type SyslogClient struct {
	conn *websocket.Conn
	send chan []byte
	hub  *SyslogHub
	ctx  context.Context
}

// WebSocket 连接管理中心
type SyslogHub struct {
	clients    map[*SyslogClient]bool
	broadcast  chan []byte
	register   chan *SyslogClient
	unregister chan *SyslogClient
	mu         sync.RWMutex
	ctx        context.Context
}

// 创建系统日志 WebSocket Hub，由 App 持有并注入 handler
func NewSyslogHub() *SyslogHub {
	return &SyslogHub{
		clients:    make(map[*SyslogClient]bool),
		broadcast:  make(chan []byte, 512),
		register:   make(chan *SyslogClient),
		unregister: make(chan *SyslogClient),
	}
}

// 启动 Hub 主循环
func (h *SyslogHub) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			h.mu.Lock()
			for client := range h.clients {
				close(client.send)
				_ = client.conn.Close()
				delete(h.clients, client)
			}
			h.mu.Unlock()
			return
		case client := <-h.register:
			h.mu.Lock()
			h.clients[client] = true
			h.mu.Unlock()
			base.Debug("SyslogWS: 新客户端连接，当前连接数:", len(h.clients))

		case client := <-h.unregister:
			h.mu.Lock()
			if _, ok := h.clients[client]; ok {
				delete(h.clients, client)
				close(client.send)
			}
			h.mu.Unlock()
			base.Debug("SyslogWS: 客户端断开，当前连接数:", len(h.clients))

		case message := <-h.broadcast:
			h.mu.RLock()
			for client := range h.clients {
				select {
				case client.send <- message:
				default:
					// 客户端缓冲区满，断开
					go client.unregister()
				}
			}
			h.mu.RUnlock()
		}
	}
}

func (c *SyslogClient) unregister() {
	select {
	case c.hub.unregister <- c:
	case <-c.ctx.Done():
	}
}

// 读取客户端消息
func (c *SyslogClient) readLoop() {
	defer func() {
		c.unregister()
		c.conn.Close()
	}()
	c.conn.SetReadLimit(512)
	c.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	c.conn.SetPongHandler(func(string) error {
		c.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		return nil
	})
	for {
		_, _, err := c.conn.ReadMessage()
		if err != nil {
			break
		}
	}
}

// 写入消息到客户端
func (c *SyslogClient) writeLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer func() {
		ticker.Stop()
		c.conn.Close()
	}()
	for {
		select {
		case <-c.ctx.Done():
			return
		case message, ok := <-c.send:
			c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if !ok {
				c.conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}
			if err := c.conn.WriteMessage(websocket.TextMessage, message); err != nil {
				return
			}
		case <-ticker.C:
			c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

// 启动系统日志实时推送
func (h *SyslogHub) start(ctx context.Context) {
	h.ctx = ctx
	go h.Run(ctx)
	go h.broadcastLoop(ctx)
}

// 监听系统日志广播通道
func (h *SyslogHub) broadcastLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case entry, ok := <-base.Syslog():
			if !ok {
				return
			}
			msg := SyslogMessage{
				Type: "syslog",
				Data: entry,
			}
			data, err := json.Marshal(msg)
			if err != nil {
				continue
			}
			select {
			case h.broadcast <- data:
			default:
				// 广播通道满则丢弃（非关键）
			}
		}
	}
}

// WebSocket 升级处理函数
func HandleSyslogWS(hub *SyslogHub, w http.ResponseWriter, r *http.Request) {
	conn, err := syslogUpgrader.Upgrade(w, r, nil)
	if err != nil {
		base.Error("SyslogWS: WebSocket升级失败:", err)
		return
	}
	if hub == nil || hub.ctx == nil {
		base.Error("SyslogWS: Hub 未初始化")
		conn.Close()
		return
	}
	client := &SyslogClient{
		conn: conn,
		send: make(chan []byte, 256),
		hub:  hub,
		ctx:  hub.ctx,
	}
	select {
	case hub.register <- client:
	case <-hub.ctx.Done():
		conn.Close()
		return
	}

	go client.writeLoop()
	go client.readLoop()
}
