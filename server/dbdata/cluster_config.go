package dbdata

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/wsczx/remlink/base"
)

var ErrConfigConflict = errors.New("配置已被其它节点修改，请刷新后重试")

var localConfigFields = map[string]bool{
	"db_type":              true,
	"db_source":            true,
	"node_id":              true,
	"node_name":            true,
	"node_admin_addr":      true,
	"admin_addr":           true,
	"server_addr":          true,
	"server_dtls_addr":     true,
	"advertise_dtls_addr":  true,
	"files_path":           true,
	"log_path":             true,
	"master_dev":           true,
	"cluster_tls_insecure": true,
}

type ClusterConfig struct {
	Id         int64  `json:"id" xorm:"pk autoincr not null"`
	Revision   int64  `json:"revision" xorm:"BigInt not null index"`
	ConfigHash string `json:"config_hash" xorm:"varchar(64) not null"`
	ConfigJSON string `json:"config_json" xorm:"'config_json' Text not null"`
	UpdatedAt  int64  `json:"updated_at" xorm:"BigInt index"`
	UpdatedBy  string `json:"updated_by" xorm:"varchar(128)"`
}

func (ClusterConfig) TableName() string { return "cluster_config" }

type ClusterConfigStore struct {
	*table[ClusterConfig]
	stateMu        sync.RWMutex
	appliedVersion int64
	appliedHash    string
}

var ClusterConfigs = &ClusterConfigStore{}

func NewClusterConfigStore(db *DB) *ClusterConfigStore {
	return &ClusterConfigStore{table: &table[ClusterConfig]{db: db}}
}

func (s *ClusterConfigStore) SetApplied(revision int64, hash string) {
	s.stateMu.Lock()
	s.appliedVersion = revision
	s.appliedHash = hash
	s.stateMu.Unlock()
}

func Config() base.ServerConfig {
	return *base.GetCfg()
}

func (s *ClusterConfigStore) Merged() base.ServerConfig {
	row, err := s.Get()
	if err != nil || row == nil {
		return *base.GetCfg()
	}
	cfg, err := s.Snapshot(row)
	if err != nil {
		return *base.GetCfg()
	}
	keepLocalConfigFields(&cfg, *base.GetCfg())
	return cfg
}

func (s *ClusterConfigStore) Version() (int64, string, error) {
	row, err := s.Get()
	if err != nil {
		return 0, "", err
	}
	if row == nil {
		latest, err := ConfigRevisions.Latest()
		if err != nil || latest == nil {
			return 0, "", err
		}
		return latest.Revision, latest.Hash, nil
	}
	return row.Revision, row.ConfigHash, nil
}

func (s *ClusterConfigStore) Applied() (int64, string) {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.appliedVersion, s.appliedHash
}

func (s *ClusterConfigStore) Get() (*ClusterConfig, error) {
	engine := s.engine()
	if engine == nil {
		return nil, nil
	}
	var row ClusterConfig
	has, err := engine.Where("id = ?", 1).Get(&row)
	if err != nil || !has {
		return nil, err
	}
	return &row, nil
}

func (s *ClusterConfigStore) Snapshot(row *ClusterConfig) (base.ServerConfig, error) {
	var sc SettingServerConfig
	if err := json.Unmarshal([]byte(row.ConfigJSON), &sc); err != nil {
		return base.ServerConfig{}, err
	}
	return sc.Config, nil
}

func ConfigHash(cfg *base.ServerConfig) string {
	if cfg == nil {
		return ""
	}
	cfgValue := reflect.ValueOf(cfg).Elem()
	cfgType := cfgValue.Type()
	fields := make([]string, 0, cfgType.NumField())
	for i := 0; i < cfgType.NumField(); i++ {
		name := strings.SplitN(cfgType.Field(i).Tag.Get("json"), ",", 2)[0]
		if name == "" || name == "-" || localConfigFields[name] {
			continue
		}
		fields = append(fields, fmt.Sprintf("%s=%v", name, cfgValue.Field(i).Interface()))
	}
	sort.Strings(fields)
	sum := sha256.Sum256([]byte(strings.Join(fields, "\n")))
	return hex.EncodeToString(sum[:])
}

func marshalConfig(cfg base.ServerConfig) (string, error) {
	b, err := json.Marshal(&SettingServerConfig{Config: cfg})
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (s *ClusterConfigStore) Init(cfg base.ServerConfig, nodeID string) (*ClusterConfig, error) {
	if row, err := s.Get(); err != nil || row != nil {
		return row, err
	}
	hash := ConfigHash(&cfg)
	configJSON, err := marshalConfig(cfg)
	if err != nil {
		return nil, err
	}
	rev, err := s.nextRevision()
	if err != nil {
		return nil, err
	}
	row := &ClusterConfig{
		Id: 1, Revision: rev, ConfigHash: hash,
		ConfigJSON: configJSON, UpdatedAt: time.Now().Unix(), UpdatedBy: nodeID,
	}
	_, err = s.database().Engine().Insert(row)
	if err != nil {
		if isDuplicateRowErr(err) {
			return s.Get()
		}
		return nil, err
	}
	return row, nil
}

func (s *ClusterConfigStore) nextRevision() (int64, error) {
	latest, err := ConfigRevisions.Latest()
	if err != nil {
		return 0, err
	}
	if latest == nil {
		return 1, nil
	}
	return latest.Revision, nil
}

type ConfigSaveResult struct {
	Revision   int64  `json:"revision"`
	ConfigHash string `json:"config_hash"`
	Restart    bool   `json:"restart"`
}

type ConfigSaveRequest struct {
	Fields        map[string]any
	ExpectedRev   int64
	ExpectedHash  string
	NodeID        string
	Name          string
	ApplyRuntime  bool
	AllowHidden   bool
	AllowReadonly bool
}

func SaveConfig(req ConfigSaveRequest) (ConfigSaveResult, error) {
	if len(req.Fields) == 0 {
		return ConfigSaveResult{}, nil
	}
	source, err := activeConfigSource()
	if err != nil {
		return ConfigSaveResult{}, err
	}
	if source == configSourceCluster {
		return saveClusterConfig(req)
	}
	return saveLegacyConfig(req)
}

type configSource int

const (
	configSourceLegacy configSource = iota
	configSourceCluster
)

func activeConfigSource() (configSource, error) {
	row, err := ClusterConfigs.Get()
	if err != nil {
		return configSourceLegacy, err
	}
	if row != nil {
		return configSourceCluster, nil
	}
	return configSourceLegacy, nil
}

func applyFields(cfg *base.ServerConfig, fields map[string]any, allowHidden, allowReadonly bool) (bool, error) {
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	sort.Strings(names)
	restart := false
	for _, name := range names {
		item, ok := base.ConfigField(name)
		if !ok {
			return false, fmt.Errorf("未知配置项: %s", name)
		}
		if (!allowHidden && item.Hidden) || (!allowReadonly && item.Readonly) {
			return false, fmt.Errorf("配置项 %s 不允许修改", name)
		}
		if err := base.ApplyConfigField(cfg, name, fields[name]); err != nil {
			return false, err
		}
		if item.Restart {
			restart = true
		}
	}
	return restart, nil
}

func saveLegacyConfig(req ConfigSaveRequest) (ConfigSaveResult, error) {
	cfg := *base.GetCfg()
	restart, err := applyFields(&cfg, req.Fields, req.AllowHidden, req.AllowReadonly)
	if err != nil {
		return ConfigSaveResult{}, err
	}
	if req.ApplyRuntime {
		applyRuntimeFields(req.Fields)
		cfg = *base.GetCfg()
	}
	if err := Settings.save(&SettingServerConfig{Config: cfg}); err != nil {
		return ConfigSaveResult{}, err
	}
	hash := ConfigHash(&cfg)
	rev, err := ConfigRevisions.Add(req.Name, req.NodeID, hash)
	if err != nil {
		return ConfigSaveResult{}, err
	}
	ClusterConfigs.SetApplied(rev, hash)
	if cfg.ClusterMode {
		_, _ = ClusterConfigs.Init(cfg, req.NodeID)
	}
	return ConfigSaveResult{Revision: rev, ConfigHash: hash, Restart: restart}, nil
}

func saveClusterConfig(req ConfigSaveRequest) (ConfigSaveResult, error) {
	engine := ClusterConfigs.engine()
	if engine == nil {
		return ConfigSaveResult{}, errors.New("集群配置存储未初始化")
	}
	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.Begin(); err != nil {
		return ConfigSaveResult{}, err
	}
	var row ClusterConfig
	has, err := sess.Where("id = ?", 1).Get(&row)
	if err != nil {
		_ = sess.Rollback()
		return ConfigSaveResult{}, err
	}
	if !has {
		_ = sess.Rollback()
		return ConfigSaveResult{}, errors.New("集群配置表未初始化")
	}
	if req.ExpectedRev > 0 && row.Revision != req.ExpectedRev {
		_ = sess.Rollback()
		return ConfigSaveResult{}, ErrConfigConflict
	}
	if req.ExpectedHash != "" && row.ConfigHash != req.ExpectedHash {
		_ = sess.Rollback()
		return ConfigSaveResult{}, ErrConfigConflict
	}

	cfg, err := ClusterConfigs.Snapshot(&row)
	if err != nil {
		_ = sess.Rollback()
		return ConfigSaveResult{}, err
	}
	restart, err := applyFields(&cfg, req.Fields, req.AllowHidden, req.AllowReadonly)
	if err != nil {
		_ = sess.Rollback()
		return ConfigSaveResult{}, err
	}
	hash := ConfigHash(&cfg)
	configJSON, err := marshalConfig(cfg)
	if err != nil {
		_ = sess.Rollback()
		return ConfigSaveResult{}, err
	}
	rev := row.Revision + 1
	res, err := sess.Exec(
		"UPDATE cluster_config SET revision = ?, config_hash = ?, config_json = ?, updated_at = ?, updated_by = ? WHERE id = 1 AND revision = ?",
		rev, hash, configJSON, time.Now().Unix(), req.NodeID, row.Revision)
	if err != nil {
		_ = sess.Rollback()
		return ConfigSaveResult{}, err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		_ = sess.Rollback()
		return ConfigSaveResult{}, ErrConfigConflict
	}
	audit := &ConfigRevision{
		Revision: rev, Name: req.Name, Hash: hash,
		NodeID: req.NodeID, CreatedAt: time.Now().Unix(),
	}
	if _, err := sess.Insert(audit); err != nil {
		_ = sess.Rollback()
		return ConfigSaveResult{}, err
	}
	if err := sess.Commit(); err != nil {
		return ConfigSaveResult{}, err
	}
	if req.ApplyRuntime {
		applyRuntimeFields(req.Fields)
	}
	return ConfigSaveResult{Revision: rev, ConfigHash: hash, Restart: restart}, nil
}

func applyRuntimeFields(fields map[string]any) {
	base.UpdateCfg(func(cfg *base.ServerConfig) {
		for name, value := range fields {
			_ = base.ApplyConfigField(cfg, name, value)
		}
	})
}

func IsLocalConfigField(name string) bool { return localConfigFields[name] }

func keepLocalConfigFields(target *base.ServerConfig, local base.ServerConfig) {
	targetValue := reflect.ValueOf(target).Elem()
	localValue := reflect.ValueOf(&local).Elem()
	targetType := targetValue.Type()
	for i := 0; i < targetType.NumField(); i++ {
		name := strings.SplitN(targetType.Field(i).Tag.Get("json"), ",", 2)[0]
		if localConfigFields[name] {
			targetValue.Field(i).Set(localValue.Field(i))
		}
	}
}

func (s *ClusterConfigStore) SyncEncoding(cfg base.ServerConfig) error {
	row, err := ClusterConfigs.Get()
	if err != nil || row == nil {
		return err
	}
	configJSON, err := marshalConfig(cfg)
	if err != nil {
		return err
	}
	_, err = ClusterConfigs.database().Engine().
		Where("id = ?", 1).Cols("config_json").
		Update(&ClusterConfig{ConfigJSON: configJSON})
	return err
}
