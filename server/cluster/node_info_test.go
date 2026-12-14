package cluster

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNodeInfoRoundTrip(t *testing.T) {
	dir := t.TempDir()
	old, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(dir))
	t.Cleanup(func() { _ = os.Chdir(old) })

	require.NoError(t, (LocalNodeInfo{
		NodeID: "node-a", Name: "节点 A", AdminAddr: "https://node-a:8800",
	}).Save())
	_, err = os.Stat(filepath.Join("conf", "node.json"))
	require.NoError(t, err)

	info, err := LoadNodeInfo("node-a", "", "")
	require.NoError(t, err)
	assert.Equal(t, "node-a", info.NodeID)
	assert.Equal(t, "节点 A", info.Name)
	assert.Equal(t, "https://node-a:8800", info.AdminAddr)
}

func TestNodeInfoRejectsNodeIDConflict(t *testing.T) {
	dir := t.TempDir()
	old, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(dir))
	t.Cleanup(func() { _ = os.Chdir(old) })

	require.NoError(t, (LocalNodeInfo{NodeID: "node-a"}).Save())
	_, err = LoadNodeInfo("node-b", "", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "不一致")
}
