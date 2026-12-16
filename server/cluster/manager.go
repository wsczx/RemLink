package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/session"
)

type NodeActions interface {
	RestartNode(context.Context) error
	UpgradeNode(context.Context) error
	UpdateNode(nodeID, name, adminAddr string) error
}

type Manager struct {
	nodeIDMu        sync.RWMutex
	nodeID          string
	bootTime        int64
	sessions        *session.SessionManager
	clusterNodes    *dbdata.ClusterNodeStore
	clusterCommands *dbdata.ClusterCommandStore
	clusterLocks    *dbdata.ClusterLockStore
	clusterConfigs  *dbdata.ClusterConfigStore
	identities      *dbdata.ClusterIdentityStore
	indexer         *SessionIndexer
	locks           *auth.LockManager
	actions         NodeActions
	databaseIDMu    sync.RWMutex
	databaseID      string
	nodeInfoMu      sync.RWMutex
	nodeInfo        LocalNodeInfo
	draining        atomic.Bool
	closing         atomic.Bool
	nodeIDChanged   atomic.Bool
	wg              sync.WaitGroup
}

type Tables struct {
	Nodes      *dbdata.ClusterNodeStore
	Commands   *dbdata.ClusterCommandStore
	Locks      *dbdata.ClusterLockStore
	Sessions   *dbdata.ClusterSessionStore
	Configs    *dbdata.ClusterConfigStore
	Identities *dbdata.ClusterIdentityStore
}

func NewManager(nodeID string, sessions *session.SessionManager, stores Tables) *Manager {
	if strings.TrimSpace(nodeID) == "" {
		nodeID = "local"
	}
	if stores.Nodes == nil || stores.Commands == nil || stores.Locks == nil || stores.Sessions == nil ||
		stores.Configs == nil || stores.Identities == nil {
		panic("cluster stores unbound")
	}
	m := &Manager{
		nodeID:          nodeID,
		sessions:        sessions,
		clusterNodes:    stores.Nodes,
		clusterCommands: stores.Commands,
		clusterLocks:    stores.Locks,
		clusterConfigs:  stores.Configs,
		identities:      stores.Identities,
		bootTime:        time.Now().Unix(),
	}
	m.indexer = NewSessionIndexer(nodeID, sessions, stores.Sessions)
	return m
}

func (m *Manager) NodeID() string {
	m.nodeIDMu.RLock()
	defer m.nodeIDMu.RUnlock()
	return m.nodeID
}

func (m *Manager) SetNodeID(id string) {
	id = strings.TrimSpace(id)
	m.nodeIDMu.Lock()
	if id == "" || id == m.nodeID {
		m.nodeIDMu.Unlock()
		return
	}
	m.nodeID = id
	m.nodeIDMu.Unlock()
	m.indexer.SetNodeID(id)
	if m.sessions != nil {
		m.sessions.SetNodeID(id)
	}
	info := m.NodeInfo()
	info.NodeID = id
	m.SetNodeInfo(info)
}
func (m *Manager) SessionIndexer() *SessionIndexer {
	return m.indexer
}
func (m *Manager) Ready() bool { return !m.draining.Load() && !m.closing.Load() }
func (m *Manager) DatabaseID() string {
	m.databaseIDMu.RLock()
	defer m.databaseIDMu.RUnlock()
	return m.databaseID
}

func (m *Manager) NodeInfo() LocalNodeInfo {
	m.nodeInfoMu.RLock()
	defer m.nodeInfoMu.RUnlock()
	return m.nodeInfo
}

func (m *Manager) SetNodeInfo(info LocalNodeInfo) {
	if info.NodeID == "" {
		info.NodeID = m.NodeID()
	}
	m.nodeInfoMu.Lock()
	m.nodeInfo = info
	m.nodeInfoMu.Unlock()
}

func (m *Manager) SetLocks(locks *auth.LockManager) { m.locks = locks }

func (m *Manager) Suspend() {
	m.nodeIDChanged.Store(true)
	m.indexer.Suspend()
}
func (m *Manager) Resume() {
	m.nodeIDChanged.Store(false)
	m.indexer.Resume()
}
func (m *Manager) SetNodeActions(actions NodeActions) { m.actions = actions }

func (m *Manager) Start(ctx context.Context) error {
	cfg := base.GetCfg()
	if !cfg.ClusterMode {
		return nil
	}
	if !strings.EqualFold(cfg.DbType, "mysql") && !strings.EqualFold(cfg.DbType, "postgres") {
		return errors.New("集群模式仅支持 MySQL/PostgreSQL")
	}
	identity, err := m.identities.Token()
	if err != nil {
		return err
	}
	m.databaseIDMu.Lock()
	m.databaseID = identity
	m.databaseIDMu.Unlock()
	info, err := LoadNodeInfo(m.NodeID(), "", "")
	if err != nil {
		base.Warn("读取本地节点信息失败:", err)
	}
	m.SetNodeInfo(info)
	if err := m.clusterCommands.Recover(m.NodeID()); err != nil {
		base.Warn("恢复集群操作失败:", err)
	}
	if rev, hash := m.clusterConfigs.Applied(); rev > 0 {
		m.indexer.SetConfigVersion(rev, hash)
	} else if rev, hash, err := m.clusterConfigs.Version(); err == nil && rev > 0 {
		m.indexer.SetConfigVersion(rev, hash)
	}
	m.indexer.Start(ctx)
	m.heartbeat(ctx)
	m.publishLocks(ctx)
	return nil
}

func (m *Manager) Enabled() bool {
	return base.GetCfg().ClusterMode
}

func (m *Manager) Stop() {
	if m == nil {
		return
	}
	m.closing.Store(true)
	m.wg.Wait()
}

func (m *Manager) heartbeat(ctx context.Context) {
	heartbeatSec := base.GetCfg().ClusterHeartbeatSec
	if heartbeatSec <= 0 || heartbeatSec > 15 {
		heartbeatSec = 5
	}
	interval := time.Duration(heartbeatSec) * time.Second
	m.tick(ctx, interval, func() {
		if m.nodeIDChanged.Load() {
			return
		}
		if identity, err := m.identities.Token(); err == nil {
			m.databaseIDMu.Lock()
			m.databaseID = identity
			m.databaseIDMu.Unlock()
		}
		status := "ready"
		if m.draining.Load() {
			status = "draining"
		}
		node := &dbdata.ClusterNode{
			NodeID:        m.NodeID(),
			Version:       base.Version(),
			Status:        status,
			LastSeen:      time.Now().Unix(),
			BootTime:      m.bootTime,
			NeedsRestart:  m.configBehind(),
			ConfigVersion: m.indexer.ConfigRevision(),
			ConfigHash:    m.indexer.ConfigHash(),
		}
		node.DatabaseID = m.DatabaseID()
		if err := m.clusterNodes.SaveHeartbeat(node); err != nil {
			base.Warn("集群节点心跳失败:", err)
		}
		cutoff := time.Now().Add(-3 * interval).Unix()
		if err := m.clusterNodes.MarkOffline(cutoff); err != nil {
			base.Warn("过期节点清理失败:", err)
		}
		if err := m.indexer.CloseStaleSessions(cutoff); err != nil {
			base.Warn("过期会话清理失败:", err)
		}
	})
}

// 执行本节点集群操作
// 同一个 request_id 已完成时直接返回；失败时返回原错误；进行中则拒绝重复执行
func (m *Manager) ExecuteOperation(ctx context.Context, req OperationRequest) error {
	if m == nil {
		return errors.New("集群管理器未初始化")
	}
	if strings.TrimSpace(req.RequestID) == "" {
		return errors.New("缺少 request_id")
	}
	if strings.TrimSpace(req.Action) == "" {
		return errors.New("缺少操作类型")
	}
	if strings.TrimSpace(req.NodeID) != req.NodeID || req.NodeID == "" {
		return errors.New("缺少目标节点")
	}
	if !strings.EqualFold(req.NodeID, m.nodeID) {
		return errors.New("目标节点不匹配")
	}
	req.NodeID = m.NodeID()

	existing, err := m.clusterCommands.GetByID(req.RequestID)
	if err != nil || existing == nil || existing.Id == 0 {
		return errors.New("操作记录不存在")
	}
	if !strings.EqualFold(existing.NodeID, m.NodeID()) {
		return errors.New("操作记录目标节点不匹配")
	}
	if req.Action != "" && !strings.EqualFold(req.Action, existing.CommandType) {
		return errors.New("操作类型与记录不一致")
	}
	if len(req.Payload) > 0 && string(req.Payload) != existing.Payload {
		return errors.New("操作内容与记录不一致")
	}

	claimed, existing, err := m.clusterCommands.Claim(req.RequestID)
	if err != nil {
		return err
	}
	if !claimed && existing != nil {
		switch existing.Status {
		case "done":
			return nil
		case "failed":
			return errors.New("操作已失败: " + existing.Error)
		case "accepted", "executing":
			return nil
		}
	}

	action := existing.CommandType
	execAction := action == "restart_node" || action == "upgrade_node"
	if execAction {
		if err := m.clusterCommands.Start(req.RequestID); err != nil {
			return err
		}
	}

	var payload struct {
		Token     string `json:"token"`
		Username  string `json:"username"`
		IP        string `json:"ip"`
		Name      string `json:"name"`
		AdminAddr string `json:"admin_addr"`
		NodeID    string `json:"node_id"`
	}
	raw := []byte(existing.Payload)
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	if err = json.Unmarshal(raw, &payload); err != nil {
		_ = m.clusterCommands.Fail(req.RequestID, err.Error())
		return err
	}

	err = nil
	switch action {
	case "kick_session":
		if payload.Token == "" {
			err = errors.New("缺少 token")
			break
		}
		m.sessions.CloseSess(payload.Token, dbdata.UserLogoutAdmin)
	case "kick_user":
		if payload.Username == "" {
			err = errors.New("缺少 username")
			break
		}
		m.sessions.CloseUserSessions(payload.Username, dbdata.UserLogoutAdmin)
	case "drain_node":
		m.draining.Store(true)
	case "reline_session":
		if payload.Token == "" {
			err = errors.New("缺少 token")
			break
		}
		m.sessions.CloseCSess(payload.Token)
	case "unlock_user_ip":
		if m.locks == nil || payload.Username == "" || payload.IP == "" {
			err = errors.New("缺少 username 或 ip")
			break
		}
		m.locks.UnlockUserIP(payload.Username, payload.IP)
	case "unlock_user":
		if m.locks == nil || payload.Username == "" {
			err = errors.New("缺少 username")
			break
		}
		m.locks.UnlockUser(payload.Username)
	case "unlock_ip":
		if m.locks == nil || payload.IP == "" {
			err = errors.New("缺少 ip")
			break
		}
		m.locks.UnlockIP(payload.IP)
	case "resume_node":
		m.draining.Store(false)
	case "restart_node":
		if m.actions == nil {
			err = errors.New("节点重启未配置")
			break
		}
		err = m.actions.RestartNode(context.Background())
	case "upgrade_node":
		if m.actions == nil {
			err = errors.New("节点升级未配置")
			break
		}
		err = m.actions.UpgradeNode(context.Background())
	case "update_node":
		if m.actions == nil {
			err = errors.New("节点更新未配置")
			break
		}
		err = m.actions.UpdateNode(payload.NodeID, payload.Name, payload.AdminAddr)
	default:
		err = errors.New("未知操作: " + action)
	}
	if err != nil {
		_ = m.clusterCommands.Fail(req.RequestID, err.Error())
		return err
	}
	_ = m.clusterCommands.Complete(req.RequestID)
	return nil
}

func (m *Manager) configBehind() bool {
	rev, hash, err := m.clusterConfigs.Version()
	if err != nil {
		return false
	}
	return rev > m.indexer.ConfigRevision() || (hash != "" && hash != m.indexer.ConfigHash())
}

func (m *Manager) publishLocks(ctx context.Context) {
	if m.locks == nil {
		return
	}
	m.tick(ctx, 5*time.Second, func() {
		infos := m.locks.Info()
		rows := make([]dbdata.ClusterLock, 0, len(infos))
		now := time.Now().Unix()
		for _, info := range infos {
			if info.State == nil || !info.State.Locked {
				continue
			}
			kind := "user"
			key := info.Username
			if info.Username != "" && info.IP != "" {
				kind = "user_ip"
				key = info.Username + "@" + info.IP
			} else if info.IP != "" {
				kind = "ip"
				key = info.IP
			}
			rows = append(rows, dbdata.ClusterLock{
				NodeID: m.NodeID(), Kind: kind, Key: key, Description: info.Description,
				Username: info.Username, Nickname: info.Nickname, IP: info.IP,
				Locked: true, Attempts: info.State.FailureCount,
				LockTime: info.State.LockTime.Unix(), LastAttempt: info.State.LastAttempt.Unix(),
				UpdatedAt: now,
			})
		}
		if err := m.clusterLocks.Replace(m.NodeID(), rows); err != nil {
			base.Warn("集群锁定状态同步失败:", err)
		}
	})
}

func (m *Manager) tick(ctx context.Context, interval time.Duration, fn func()) {
	m.wg.Add(1)
	base.SafeGo(func() {
		defer m.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		fn()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				fn()
			}
		}
	})
}
