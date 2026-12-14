package admin

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRejectSQLiteClusterMode(t *testing.T) {
	assert.Error(t, validClusterModeDB("cluster_mode", true, "sqlite3"))
	assert.Error(t, validClusterModeDB("cluster_mode", "true", "sqlite3"))
	assert.NoError(t, validClusterModeDB("cluster_mode", true, "mysql"))
	assert.NoError(t, validClusterModeDB("cluster_mode", false, "sqlite3"))
	assert.NoError(t, validClusterModeDB("node_name", true, "sqlite3"))
}
