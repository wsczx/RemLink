package dbdata

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRenameNodeIDUpdatesEveryTable(t *testing.T) {
	preIpData(t)
	defer closeIpdata()

	engine := getDB().Engine()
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

	require.NoError(t, ClusterNodes.Rename("old-node", "new-node"))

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

	engine := getDB().Engine()
	_, err := engine.Insert(&ClusterNode{NodeID: "old-node", Status: "ready"},
		&ClusterNode{NodeID: "taken-node", Status: "ready"})
	require.NoError(t, err)

	require.Error(t, ClusterNodes.Rename("old-node", "taken-node"))

	old, err := engine.Table("cluster_node").Where("node_id = ?", "old-node").Count()
	require.NoError(t, err)
	assert.Equal(t, int64(1), old)
}
