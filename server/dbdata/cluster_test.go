package dbdata

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wsczx/remlink/base"
)

func TestSaveConfigLegacyModeKeepsServerConfig(t *testing.T) {
	preIpData(t)
	defer closeIpdata()
	cfg := *base.GetCfg()
	cfg.ClusterMode = false
	cfg.MaxClient = 11
	base.SetCfgForTest(&cfg)

	result, err := testDB(t).SaveConfig(ConfigSaveRequest{
		Fields: map[string]any{"issuer": "legacy-name"}, Name: "issuer", ApplyRuntime: true,
	})
	require.NoError(t, err)
	assert.Equal(t, "legacy-name", base.GetCfg().Issuer)
	assert.Greater(t, result.Revision, int64(0))
}

func TestSaveConfigClusterModePatchAndConflict(t *testing.T) {
	preIpData(t)
	defer closeIpdata()
	cfg := *base.GetCfg()
	cfg.ClusterMode = true
	cfg.MaxClient = 11
	cfg.Issuer = "old-name"
	base.SetCfgForTest(&cfg)

	row, err := testDB(t).ClusterConfigs.Init(cfg, "node-a")
	require.NoError(t, err)
	result, err := testDB(t).SaveConfig(ConfigSaveRequest{
		Fields: map[string]any{"issuer": "new-name"}, ExpectedRev: row.Revision,
		ExpectedHash: row.ConfigHash, NodeID: "node-a", Name: "issuer",
	})
	require.NoError(t, err)

	current, err := testDB(t).ClusterConfigs.Get()
	require.NoError(t, err)
	snapshot, err := testDB(t).ClusterConfigs.Snapshot(current)
	require.NoError(t, err)
	assert.Equal(t, "new-name", snapshot.Issuer)
	assert.Equal(t, 11, snapshot.MaxClient)
	assert.Equal(t, row.Revision+1, result.Revision)

	_, err = testDB(t).SaveConfig(ConfigSaveRequest{
		Fields: map[string]any{"issuer": "stale-name"}, ExpectedRev: row.Revision,
		ExpectedHash: row.ConfigHash, NodeID: "node-a", Name: "issuer",
	})
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrConfigConflict))
}

func TestConfigHashIgnoresLocalFields(t *testing.T) {
	a := &base.ServerConfig{Issuer: "a", AdminAddr: ":8800", NodeName: "node-a"}
	b := &base.ServerConfig{Issuer: "a", AdminAddr: ":18800", NodeName: "node-b"}
	assert.Equal(t, ConfigHash(a), ConfigHash(b))

	b.Issuer = "b"
	assert.NotEqual(t, ConfigHash(a), ConfigHash(b))
}

func TestSaveConfigUsesStoredSourceWhenRuntimeModeLags(t *testing.T) {
	preIpData(t)
	defer closeIpdata()

	cfg := *base.GetCfg()
	cfg.ClusterMode = false
	cfg.ServerDTLS = false
	base.SetCfgForTest(&cfg)

	row, err := testDB(t).ClusterConfigs.Init(cfg, "node-a")
	require.NoError(t, err)
	require.NotNil(t, row)

	result, err := testDB(t).SaveConfig(ConfigSaveRequest{
		Fields: map[string]any{"server_dtls": true}, ExpectedRev: row.Revision,
		ExpectedHash: row.ConfigHash, NodeID: "node-a", Name: "server_dtls",
	})
	require.NoError(t, err)
	assert.Greater(t, result.Revision, row.Revision)

	current, err := testDB(t).ClusterConfigs.Get()
	require.NoError(t, err)
	snapshot, err := testDB(t).ClusterConfigs.Snapshot(current)
	require.NoError(t, err)
	assert.True(t, snapshot.ServerDTLS)
}

func TestSettingsSaveRejectsServerConfig(t *testing.T) {
	preIpData(t)
	defer closeIpdata()

	err := testDB(t).Settings.Save(&SettingServerConfig{Config: *base.GetCfg()})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "SaveConfig")
	err = testDB(t).Settings.SessAdd(getEngine().Engine().NewSession(), &SettingServerConfig{Config: *base.GetCfg()})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "SaveConfig")

	require.NoError(t, testDB(t).Settings.save(&SettingServerConfig{Config: *base.GetCfg()}))
}

func TestSaveConfigAppliesLogLevelAtRuntime(t *testing.T) {
	preIpData(t)
	defer closeIpdata()

	oldLevel := base.GetCfg().LogLevel
	oldRuntimeLevel := base.GetLogLevelName(base.GetLogLevel())
	defer func() {
		cfg := *base.GetCfg()
		cfg.LogLevel = oldLevel
		base.SetCfgForTest(&cfg)
		base.Log().SetLevel(oldRuntimeLevel)
	}()

	_, err := testDB(t).SaveConfig(ConfigSaveRequest{
		Fields: map[string]any{"log_level": "debug"}, Name: "log_level", ApplyRuntime: true,
	})
	require.NoError(t, err)
	assert.Equal(t, "debug", base.GetCfg().LogLevel)
	assert.Equal(t, base.LogLevelDebug, base.GetLogLevel())
}

func TestRenameNodeIDUpdatesEveryTable(t *testing.T) {
	preIpData(t)
	defer closeIpdata()

	engine := getEngine().Engine()
	rows := []any{
		&ClusterNode{NodeID: "old-node", Status: "ready"},
		&ClusterSession{Token: "rename-token", NodeID: "old-node", Status: "active"},
		&ClusterLock{NodeID: "old-node", Key: "rename-key"},
		&ClusterCommand{CommandId: "rename-cmd", NodeID: "old-node", Status: "done"},
		&ConfigRevision{Revision: 1, NodeID: "old-node"},
		&StatsOnline{NodeID: "old-node", NumGroups: "{}"},
		&StatsNetwork{NodeID: "old-node", UpGroups: "{}", DownGroups: "{}"},
		&StatsCpu{NodeID: "old-node"},
		&StatsMem{NodeID: "old-node"},
		&IpMap{IpAddr: "10.9.8.7", NodeID: "old-node"},
	}
	for _, row := range rows {
		_, err := engine.Insert(row)
		require.NoError(t, err)
	}

	require.NoError(t, testDB(t).ClusterNodes.Rename("old-node", "new-node"))

	tables := []string{
		"cluster_node", "cluster_session", "cluster_lock", "cluster_command",
		"config_revision", "stats_online", "stats_network", "stats_cpu", "stats_mem", "ip_map",
	}
	for _, table := range tables {
		count, err := engine.Table(table).Where("node_id = ?", "old-node").Count()
		require.NoError(t, err)
		assert.Zero(t, count, "%s 不应残留旧 node_id", table)
		count, err = engine.Table(table).Where("node_id = ?", "new-node").Count()
		require.NoError(t, err)
		assert.Equal(t, int64(1), count, "%s 应有新 node_id", table)
	}
}

func TestRenameNodeIDRejectsExistingTarget(t *testing.T) {
	preIpData(t)
	defer closeIpdata()

	engine := getEngine().Engine()
	_, err := engine.Insert(&ClusterNode{NodeID: "old-node", Status: "ready"},
		&ClusterNode{NodeID: "taken-node", Status: "ready"})
	require.NoError(t, err)

	require.Error(t, testDB(t).ClusterNodes.Rename("old-node", "taken-node"))

	old, err := engine.Table("cluster_node").Where("node_id = ?", "old-node").Count()
	require.NoError(t, err)
	assert.Equal(t, int64(1), old)
}

func TestStatsTablesCarryNodeDimension(t *testing.T) {
	ast := assert.New(t)
	preIpData(t)
	defer closeIpdata()

	metas, err := getEngine().Engine().DBMetas()
	require.NoError(t, err)

	columns := map[string]map[string]bool{}
	for _, meta := range metas {
		cols := map[string]bool{}
		for _, col := range meta.Columns() {
			cols[col.Name] = true
		}
		columns[meta.Name] = cols
	}

	for _, table := range []string{"stats_online", "stats_network", "stats_cpu", "stats_mem"} {
		require.NotNil(t, columns[table], table)
		ast.True(columns[table]["node_id"], "%s must contain node_id column", table)
	}
	for _, table := range []string{"cluster_stats_online", "cluster_stats_network", "cluster_stats_cpu", "cluster_stats_mem"} {
		ast.Nil(columns[table], "%s should not exist", table)
	}
}
