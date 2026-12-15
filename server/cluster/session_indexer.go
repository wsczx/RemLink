package cluster

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/session"
)

type SessionIndexer struct {
	nodeIDMu        sync.RWMutex
	nodeID          string
	sessions        *session.SessionManager
	nodeSessions    *dbdata.ClusterSessionStore
	configHash      atomic.Value
	events          chan sessionEvent
	configRevision  atomic.Int64
	wg              sync.WaitGroup
	writesSuspended atomic.Bool
}

type sessionEvent struct {
	token  string
	closed bool
}

func NewSessionIndexer(nodeID string, sessions *session.SessionManager, nodeSessions *dbdata.ClusterSessionStore) *SessionIndexer {
	if nodeSessions == nil {
		panic("cluster session store unbound")
	}
	return &SessionIndexer{
		nodeID:       nodeID,
		sessions:     sessions,
		nodeSessions: nodeSessions,
		events:       make(chan sessionEvent, 1024),
	}
}

func (o *SessionIndexer) Start(ctx context.Context) {
	o.wg.Add(1)
	base.SafeGo(func() {
		defer o.wg.Done()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case ev := <-o.events:
				o.apply(ev)
			case <-ticker.C:
				o.syncOnline()
			}
		}
	})
}

func (o *SessionIndexer) Added(token string) {
	if token == "" {
		return
	}
	select {
	case o.events <- sessionEvent{token: token}:
	default:
		base.Warn("集群会话索引队列已满:", token)
	}
}

func (o *SessionIndexer) Closed(token string) {
	if token == "" {
		return
	}
	select {
	case o.events <- sessionEvent{token: token, closed: true}:
	default:
	}
}

func (o *SessionIndexer) ConfigRevision() int64 { return o.configRevision.Load() }
func (o *SessionIndexer) ConfigHash() string {
	if v := o.configHash.Load(); v != nil {
		return v.(string)
	}
	return ""
}

func (o *SessionIndexer) SetConfigVersion(revision int64, configHash string) {
	o.configRevision.Store(revision)
	o.configHash.Store(configHash)
}

func (o *SessionIndexer) NodeID() string {
	o.nodeIDMu.RLock()
	defer o.nodeIDMu.RUnlock()
	return o.nodeID
}

func (o *SessionIndexer) SetNodeID(id string) {
	o.nodeIDMu.Lock()
	o.nodeID = id
	o.nodeIDMu.Unlock()
}

func (o *SessionIndexer) Suspend() { o.writesSuspended.Store(true) }
func (o *SessionIndexer) Resume()  { o.writesSuspended.Store(false) }

func (o *SessionIndexer) apply(ev sessionEvent) {
	if o.writesSuspended.Load() {
		return
	}
	if ev.closed {
		if err := o.close(ev.token); err != nil {
			base.Warn("集群会话关闭索引失败:", err)
		}
		return
	}
	if err := o.upsert(ev.token); err != nil {
		base.Warn("集群会话索引写入失败:", err)
		o.requeue(ev)
	}
}

func (o *SessionIndexer) sessionRow(token string, online *session.Online, now int64) (*dbdata.ClusterSession, error) {
	payload, err := json.Marshal(online)
	if err != nil {
		return nil, err
	}
	status := "active"
	if !online.IsActive {
		status = "sleeper"
	}
	return &dbdata.ClusterSession{
		Token:       token,
		NodeID:      o.NodeID(),
		Username:    online.Username,
		Group:       online.Group,
		MacAddr:     online.MacAddr,
		ClientIp:    online.Ip.String(),
		RemoteAddr:  online.RemoteAddr,
		ClientType:  online.Client,
		Status:      status,
		ConnectedAt: online.LastLogin.Unix(),
		LastSeenAt:  now,
		Payload:     string(payload),
	}, nil
}

func (o *SessionIndexer) upsert(token string) error {
	online := o.findOnline(token)
	if online == nil {
		return nil
	}
	return o.upsertAt(token, online, time.Now().Unix())
}

func (o *SessionIndexer) upsertAt(token string, online *session.Online, now int64) error {
	row, err := o.sessionRow(token, online, now)
	if err != nil {
		return err
	}
	return o.nodeSessions.Upsert(row)
}

func (o *SessionIndexer) close(token string) error {
	return o.nodeSessions.Close(token)
}

func (o *SessionIndexer) requeue(ev sessionEvent) {
	select {
	case o.events <- ev:
	case <-time.After(10 * time.Millisecond):
	}
}

func (o *SessionIndexer) findOnline(token string) *session.Online {
	rows := o.sessions.ListOnline("", "", true)
	for i := range rows {
		if rows[i].Token == token && rows[i].Ip != nil {
			return &rows[i]
		}
	}
	return nil
}

func (o *SessionIndexer) syncOnline() {
	if o.writesSuspended.Load() {
		return
	}
	rows := o.sessions.ListOnline("", "", true)
	now := time.Now().Unix()
	tokens := make([]string, 0, len(rows))
	for i := range rows {
		if rows[i].Ip == nil {
			continue
		}
		tokens = append(tokens, rows[i].Token)
		if err := o.upsertAt(rows[i].Token, &rows[i], now); err != nil {
			base.Warn("集群会话索引同步失败:", err)
		}
	}
	if err := o.nodeSessions.CloseMissing(o.NodeID(), tokens); err != nil {
		base.Warn("集群会话索引清理失败:", err)
	}
}

func (o *SessionIndexer) CloseStaleSessions(cutoff int64) error {
	var firstErr error
	for _, nodeID := range o.NodesWithStaleSessions(cutoff) {
		if err := o.nodeSessions.CloseStale(nodeID, cutoff); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (o *SessionIndexer) NodesWithStaleSessions(cutoff int64) []string {
	rows, err := o.nodeSessions.AllStatus()
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, row := range rows {
		if row.LastSeenAt < cutoff && !seen[row.NodeID] {
			seen[row.NodeID] = true
			out = append(out, row.NodeID)
		}
	}
	return out
}
