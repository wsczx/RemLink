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

	result, err := SaveConfig(ConfigSaveRequest{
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

	row, err := ClusterConfigs.Init(cfg, "node-a")
	require.NoError(t, err)
	result, err := SaveConfig(ConfigSaveRequest{
		Fields: map[string]any{"issuer": "new-name"}, ExpectedRev: row.Revision,
		ExpectedHash: row.ConfigHash, NodeID: "node-a", Name: "issuer",
	})
	require.NoError(t, err)

	current, err := ClusterConfigs.Get()
	require.NoError(t, err)
	snapshot, err := ClusterConfigs.Snapshot(current)
	require.NoError(t, err)
	assert.Equal(t, "new-name", snapshot.Issuer)
	assert.Equal(t, 11, snapshot.MaxClient)
	assert.Equal(t, row.Revision+1, result.Revision)

	_, err = SaveConfig(ConfigSaveRequest{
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

	row, err := ClusterConfigs.Init(cfg, "node-a")
	require.NoError(t, err)
	require.NotNil(t, row)

	result, err := SaveConfig(ConfigSaveRequest{
		Fields: map[string]any{"server_dtls": true}, ExpectedRev: row.Revision,
		ExpectedHash: row.ConfigHash, NodeID: "node-a", Name: "server_dtls",
	})
	require.NoError(t, err)
	assert.Greater(t, result.Revision, row.Revision)

	current, err := ClusterConfigs.Get()
	require.NoError(t, err)
	snapshot, err := ClusterConfigs.Snapshot(current)
	require.NoError(t, err)
	assert.True(t, snapshot.ServerDTLS)
}

func TestSettingsSaveRejectsServerConfig(t *testing.T) {
	preIpData(t)
	defer closeIpdata()

	err := Settings.Save(&SettingServerConfig{Config: *base.GetCfg()})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "SaveConfig")
	err = Settings.SessAdd(getDB().Engine().NewSession(), &SettingServerConfig{Config: *base.GetCfg()})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "SaveConfig")

	require.NoError(t, Settings.save(&SettingServerConfig{Config: *base.GetCfg()}))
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

	_, err := SaveConfig(ConfigSaveRequest{
		Fields: map[string]any{"log_level": "debug"}, Name: "log_level", ApplyRuntime: true,
	})
	require.NoError(t, err)
	assert.Equal(t, "debug", base.GetCfg().LogLevel)
	assert.Equal(t, base.LogLevelDebug, base.GetLogLevel())
}
