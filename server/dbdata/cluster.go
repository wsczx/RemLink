package dbdata

import (
	"errors"
	"strings"
	"time"

	"github.com/wsczx/remlink/pkg/utils"
)

type ClusterNode struct {
	Id            int64  `json:"id" xorm:"pk autoincr not null"`
	NodeID        string `json:"node_id" xorm:"varchar(64) 'node_id' not null unique index"`
	Name          string `json:"name" xorm:"varchar(128) not null"`
	AdminAddr     string `json:"admin_addr" xorm:"varchar(256)"`
	Version       string `json:"version" xorm:"varchar(64)"`
	Status        string `json:"status" xorm:"varchar(32)"`
	LastSeen      int64  `json:"last_seen" xorm:"BigInt index"`
	BootTime      int64  `json:"boot_time" xorm:"BigInt"`
	NeedsRestart  bool   `json:"needs_restart" xorm:"Bool"`
	ConfigVersion int64  `json:"config_version" xorm:"BigInt"`
	ConfigHash    string `json:"config_hash" xorm:"varchar(64)"`
	DatabaseID    string `json:"db_identity" xorm:"varchar(64) 'db_identity' index"`
}

func (ClusterNode) TableName() string { return "cluster_node" }

type ClusterIdentity struct {
	Id        int64  `json:"id" xorm:"pk autoincr not null"`
	Token     string `json:"token" xorm:"varchar(64) not null unique"`
	CreatedAt int64  `json:"created_at" xorm:"BigInt"`
}

func (ClusterIdentity) TableName() string { return "cluster_identity" }

type ClusterLock struct {
	Id          int64  `json:"id" xorm:"pk autoincr not null"`
	NodeID      string `json:"node_id" xorm:"varchar(64) 'node_id' index"`
	Kind        string `json:"kind" xorm:"varchar(32)"`
	Key         string `json:"key" xorm:"varchar(128) index"`
	Description string `json:"description" xorm:"varchar(128)"`
	Username    string `json:"username" xorm:"varchar(128)"`
	Nickname    string `json:"nickname" xorm:"varchar(128)"`
	IP          string `json:"ip" xorm:"varchar(64)"`
	Locked      bool   `json:"locked" xorm:"Bool"`
	Attempts    int    `json:"attempts" xorm:"Int"`
	LockTime    int64  `json:"lock_time" xorm:"BigInt"`
	LastAttempt int64  `json:"last_attempt" xorm:"BigInt"`
	UpdatedAt   int64  `json:"updated_at" xorm:"BigInt"`
}

func (ClusterLock) TableName() string { return "cluster_lock" }

type ClusterSession struct {
	Id          int64  `json:"id" xorm:"pk autoincr not null"`
	Token       string `json:"token" xorm:"varchar(128) not null unique index"`
	NodeID      string `json:"node_id" xorm:"varchar(64) 'node_id' index"`
	Username    string `json:"username" xorm:"varchar(128) index"`
	Group       string `json:"group" xorm:"varchar(128)"`
	MacAddr     string `json:"mac_addr" xorm:"varchar(64)"`
	ClientIp    string `json:"client_ip" xorm:"varchar(64)"`
	RemoteAddr  string `json:"remote_addr" xorm:"varchar(128)"`
	ClientType  string `json:"client_type" xorm:"varchar(64)"`
	Status      string `json:"status" xorm:"varchar(32) index"`
	ConnectedAt int64  `json:"connected_at" xorm:"BigInt"`
	LastSeenAt  int64  `json:"last_seen_at" xorm:"BigInt"`
	ClosedAt    int64  `json:"closed_at" xorm:"BigInt"`
	Payload     string `json:"payload" xorm:"Text"`
}

func (ClusterSession) TableName() string { return "cluster_session" }

type ClusterCommand struct {
	Id          int64  `json:"id" xorm:"pk autoincr not null"`
	CommandId   string `json:"command_id" xorm:"varchar(64) not null unique index"`
	NodeID      string `json:"node_id" xorm:"varchar(64) 'node_id' index"`
	CommandType string `json:"command_type" xorm:"varchar(32)"`
	Payload     string `json:"payload" xorm:"Text"`
	Status      string `json:"status" xorm:"varchar(32) index"`
	CreatedAt   int64  `json:"created_at" xorm:"BigInt index"`
	ExpiresAt   int64  `json:"expires_at" xorm:"BigInt index"`
	AcceptedAt  int64  `json:"accepted_at" xorm:"BigInt"`
	FinishedAt  int64  `json:"finished_at" xorm:"BigInt"`
	Error       string `json:"error" xorm:"Text"`
}

func (ClusterCommand) TableName() string { return "cluster_command" }

type ConfigRevision struct {
	Id        int64  `json:"id" xorm:"pk autoincr not null"`
	Revision  int64  `json:"revision" xorm:"BigInt index"`
	Name      string `json:"name" xorm:"varchar(64) index"`
	Hash      string `json:"hash" xorm:"varchar(64)"`
	NodeID    string `json:"node_id" xorm:"varchar(64) 'node_id'"`
	CreatedAt int64  `json:"created_at" xorm:"BigInt"`
}

func (ConfigRevision) TableName() string { return "config_revision" }

type ClusterNodeStore struct{ *table[ClusterNode] }
type ClusterSessionStore struct{ *table[ClusterSession] }
type ClusterCommandStore struct{ *table[ClusterCommand] }
type ConfigRevisionStore struct{ *table[ConfigRevision] }
type ClusterIdentityStore struct{ *table[ClusterIdentity] }
type ClusterLockStore struct{ *table[ClusterLock] }

var (
	ClusterNodes      = &ClusterNodeStore{}
	ClusterSessions   = &ClusterSessionStore{}
	ClusterCommands   = &ClusterCommandStore{}
	ConfigRevisions   = &ConfigRevisionStore{}
	ClusterIdentities = &ClusterIdentityStore{}
	ClusterLocks      = &ClusterLockStore{}
)

func NewClusterNodeStore(db *DB) *ClusterNodeStore {
	return &ClusterNodeStore{table: &table[ClusterNode]{db: db}}
}
func NewClusterSessionStore(db *DB) *ClusterSessionStore {
	return &ClusterSessionStore{table: &table[ClusterSession]{db: db}}
}
func NewClusterCommandStore(db *DB) *ClusterCommandStore {
	return &ClusterCommandStore{table: &table[ClusterCommand]{db: db}}
}
func NewConfigRevisionStore(db *DB) *ConfigRevisionStore {
	return &ConfigRevisionStore{table: &table[ConfigRevision]{db: db}}
}
func NewClusterIdentityStore(db *DB) *ClusterIdentityStore {
	return &ClusterIdentityStore{table: &table[ClusterIdentity]{db: db}}
}
func NewClusterLockStore(db *DB) *ClusterLockStore {
	return &ClusterLockStore{table: &table[ClusterLock]{db: db}}
}

func (s *ClusterNodeStore) SaveHeartbeat(v *ClusterNode) error {
	old, err := s.Get("node_id", v.NodeID)
	if err != nil || old == nil || old.Id == 0 {
		v.Id = 0
		return s.Insert(v)
	}
	v.Id = old.Id
	_, err = s.database().Engine().ID(old.Id).
		Cols("version", "status", "last_seen", "boot_time", "needs_restart", "config_version", "config_hash", "database_id").
		Update(v)
	return err
}

func (s *ClusterNodeStore) UpdateInfo(nodeID, name, adminAddr string) error {
	_, err := s.database().Engine().
		Where("node_id = ?", nodeID).
		Cols("name", "admin_addr").
		Update(&ClusterNode{Name: name, AdminAddr: adminAddr})
	return err
}

func (s *ClusterNodeStore) Alive(cutoff int64) ([]ClusterNode, error) {
	return s.FindWhere(0, 0, "last_seen >= ?", cutoff)
}

func (s *ClusterNodeStore) MarkOffline(cutoff int64) error {
	_, err := s.database().Engine().Where("last_seen < ?", cutoff).Cols("status").Update(&ClusterNode{Status: "offline"})
	return err
}

func (s *ClusterSessionStore) Upsert(v *ClusterSession) error {
	old, err := s.Get("token", v.Token)
	if err != nil || old == nil || old.Id == 0 {
		v.Id = 0
		return s.Insert(v)
	}
	v.ClosedAt = 0
	_, err = s.database().Engine().ID(old.Id).AllCols().Update(v)
	return err
}

func (s *ClusterSessionStore) Close(token string) error {
	v, err := s.Get("token", token)
	if err != nil || v == nil || v.Id == 0 {
		return nil
	}
	v.Status = "closed"
	v.ClosedAt = time.Now().Unix()
	_, err = s.database().Engine().ID(v.Id).Cols("status", "closed_at").Update(v)
	return err
}

func (s *ClusterSessionStore) Active() ([]ClusterSession, error) {
	return s.FindWhere(0, 0, "status = ?", "active")
}

func (s *ClusterSessionStore) AllStatus() ([]ClusterSession, error) {
	return s.FindWhere(0, 0, "status IN (?, ?)", "active", "sleeper")
}

func (s *ClusterSessionStore) CloseMissing(nodeID string, tokens []string) error {
	engine := s.database().Engine()
	q := engine.Where("node_id = ? AND status IN (?, ?)", nodeID, "active", "sleeper")
	if len(tokens) > 0 {
		q = q.NotIn("token", tokens)
	}
	_, err := q.Cols("status", "closed_at").Update(&ClusterSession{Status: "closed", ClosedAt: time.Now().Unix()})
	return err
}

func (s *ClusterSessionStore) CloseStale(nodeID string, cutoff int64) error {
	_, err := s.database().Engine().
		Where("node_id = ? AND last_seen_at < ? AND status IN (?, ?)", nodeID, cutoff, "active", "sleeper").
		Cols("status", "closed_at").
		Update(&ClusterSession{Status: "closed", ClosedAt: time.Now().Unix()})
	return err
}

func (s *ClusterCommandStore) Recent(limit int) ([]ClusterCommand, error) {
	engine := s.engine()
	if engine == nil {
		return []ClusterCommand{}, nil
	}
	if limit <= 0 {
		limit = 100
	}
	var rows []ClusterCommand
	err := engine.Desc("id").Limit(limit).Find(&rows)
	if rows == nil {
		rows = []ClusterCommand{}
	}
	return rows, err
}

func (s *ClusterCommandStore) GetByID(commandID string) (*ClusterCommand, error) {
	row, err := s.Get("command_id", commandID)
	if err != nil && utils.CheckErrNotFound(err) {
		return nil, nil
	}
	return row, err
}

func (s *ClusterCommandStore) Create(commandID, nodeID, action, payload string, ttl time.Duration) (bool, *ClusterCommand, error) {
	existing, err := s.GetByID(commandID)
	if err != nil {
		return false, nil, err
	}
	if existing != nil && existing.Id > 0 {
		return false, existing, nil
	}
	now := time.Now().Unix()
	row := &ClusterCommand{
		CommandId: commandID, NodeID: nodeID, CommandType: action, Payload: payload,
		Status: "pending", CreatedAt: now, ExpiresAt: now + int64(ttl.Seconds()),
	}
	if err := s.Insert(row); err != nil {
		if isDuplicateRowErr(err) {
			existing, getErr := s.GetByID(commandID)
			return false, existing, getErr
		}
		return false, nil, err
	}
	return true, row, nil
}

func (s *ClusterCommandStore) Claim(commandID string) (bool, *ClusterCommand, error) {
	row, err := s.GetByID(commandID)
	if err != nil || row == nil || row.Id == 0 {
		return false, row, err
	}
	now := time.Now().Unix()
	expired := row.ExpiresAt > 0 && now > row.ExpiresAt
	if expired && row.Status == "pending" {
		if err := s.Reject(commandID, "操作超时"); err != nil {
			return false, row, err
		}
		row.Status = "failed"
		row.Error = "操作超时"
		return false, row, nil
	}
	if expired && (row.Status == "accepted" || row.Status == "executing") {
		if err := s.Fail(commandID, "操作超时"); err != nil {
			return false, row, err
		}
		row.Status = "failed"
		row.Error = "操作超时"
		return false, row, nil
	}
	if row.Status != "pending" {
		return false, row, nil
	}
	res, err := s.database().Engine().
		Where("id = ? AND status = ?", row.Id, "pending").
		Cols("status", "accepted_at").
		Update(&ClusterCommand{Status: "accepted", AcceptedAt: now})
	if err != nil {
		return false, row, err
	}
	if res == 0 {
		row, err = s.GetByID(commandID)
		return false, row, err
	}
	row.Status = "accepted"
	row.AcceptedAt = now
	return true, row, nil
}

func (s *ClusterCommandStore) Start(commandID string) error {
	_, err := s.database().Engine().
		Where("command_id = ? AND status = ?", commandID, "accepted").
		Cols("status").
		Update(&ClusterCommand{Status: "executing"})
	return err
}

func (s *ClusterCommandStore) Recover(nodeID string) error {
	var rows []ClusterCommand
	if err := s.database().Engine().Where("node_id = ? AND status = ?", nodeID, "executing").Find(&rows); err != nil {
		return err
	}
	now := time.Now().Unix()
	for i := range rows {
		row := &rows[i]
		status, errText := "done", ""
		if row.ExpiresAt > 0 && now > row.ExpiresAt {
			status, errText = "failed", "操作超时"
		} else if row.CommandType != "restart_node" && row.CommandType != "upgrade_node" {
			status, errText = "failed", "进程重启导致操作中断"
		}
		if _, err := s.database().Engine().ID(row.Id).Cols("status", "error", "finished_at").
			Update(&ClusterCommand{Status: status, Error: errText, FinishedAt: now}); err != nil {
			return err
		}
	}
	return nil
}

func (s *ClusterCommandStore) Complete(commandID string) error {
	now := time.Now().Unix()
	_, err := s.database().Engine().
		Where("command_id = ? AND status IN ('accepted', 'executing')", commandID).
		Cols("status", "finished_at").
		Update(&ClusterCommand{Status: "done", FinishedAt: now})
	return err
}

func (s *ClusterCommandStore) Fail(commandID, errText string) error {
	now := time.Now().Unix()
	_, err := s.database().Engine().
		Where("command_id = ? AND status IN ('accepted', 'executing')", commandID).
		Cols("status", "error", "finished_at").
		Update(&ClusterCommand{Status: "failed", Error: errText, FinishedAt: now})
	return err
}

func (s *ClusterCommandStore) Reject(commandID, errText string) error {
	now := time.Now().Unix()
	_, err := s.database().Engine().
		Where("command_id = ? AND status IN ('pending', 'accepted')", commandID).
		Cols("status", "error", "finished_at").
		Update(&ClusterCommand{Status: "failed", Error: errText, FinishedAt: now})
	return err
}

func (s *ConfigRevisionStore) Append(name, nodeID, configHash string) (int64, error) {
	latest, err := s.Latest()
	if err != nil && !utils.CheckErrNotFound(err) {
		return 0, err
	}
	rev := int64(1)
	if latest != nil {
		rev = latest.Revision + 1
	}
	row := &ConfigRevision{
		Revision: rev, Name: name, Hash: configHash,
		NodeID: nodeID, CreatedAt: time.Now().Unix(),
	}
	if err := s.Insert(row); err != nil {
		return 0, err
	}
	return rev, nil
}

func (s *ConfigRevisionStore) Latest() (*ConfigRevision, error) {
	engine := s.engine()
	if engine == nil {
		return nil, nil
	}
	var row ConfigRevision
	has, err := engine.Desc("revision").Get(&row)
	if err != nil || !has {
		return nil, err
	}
	return &row, nil
}

func (s *ClusterIdentityStore) Token() (string, error) {
	token := utils.RandomHex(16)
	row, err := s.Get("id", 1)
	if err != nil && !utils.CheckErrNotFound(err) {
		return "", err
	}
	if row != nil && row.Id > 0 {
		if row.Token != "" {
			return row.Token, nil
		}
		_, err = s.database().Engine().ID(row.Id).Cols("token", "created_at").
			Update(&ClusterIdentity{Token: token, CreatedAt: time.Now().Unix()})
		if err != nil {
			return "", err
		}
		return token, nil
	}
	if err := s.Insert(&ClusterIdentity{Id: 1, Token: token, CreatedAt: time.Now().Unix()}); err != nil {
		if isDuplicateRowErr(err) {
			return s.Token()
		}
		return "", err
	}
	return token, nil
}

func (s *ClusterLockStore) Replace(nodeID string, rows []ClusterLock) error {
	engine := s.database().Engine()
	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.Begin(); err != nil {
		return err
	}
	if _, err := sess.Where("node_id = ?", nodeID).Delete(&ClusterLock{}); err != nil {
		_ = sess.Rollback()
		return err
	}
	now := time.Now().Unix()
	for i := range rows {
		rows[i].Id = 0
		rows[i].NodeID = nodeID
		rows[i].UpdatedAt = now
		if _, err := sess.Insert(&rows[i]); err != nil {
			_ = sess.Rollback()
			return err
		}
	}
	return sess.Commit()
}

func (s *ClusterLockStore) Active() ([]ClusterLock, error) {
	return s.FindWhere(0, 0, "locked = ?", true)
}

func (s *ClusterNodeStore) Rename(oldID, newID string) error {
	oldID = strings.TrimSpace(oldID)
	newID = strings.TrimSpace(newID)
	if oldID == "" || newID == "" || oldID == newID {
		return nil
	}
	engine := getDB().Engine()
	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.Begin(); err != nil {
		return err
	}
	has, err := sess.Where("node_id = ?", newID).Exist(&ClusterNode{})
	if err != nil {
		_ = sess.Rollback()
		return err
	}
	if has {
		_ = sess.Rollback()
		return errors.New("节点 ID 已存在")
	}
	tables := []string{
		"cluster_node", "cluster_session", "cluster_lock", "cluster_command",
		"config_revision", "stats_online", "stats_network", "stats_cpu", "stats_mem",
	}
	for _, table := range tables {
		if _, err := sess.Exec("UPDATE "+table+" SET node_id = ? WHERE node_id = ?", newID, oldID); err != nil {
			_ = sess.Rollback()
			return err
		}
	}
	if err := IpMaps.RenameNode(sess, oldID, newID); err != nil {
		_ = sess.Rollback()
		return err
	}
	return sess.Commit()
}
