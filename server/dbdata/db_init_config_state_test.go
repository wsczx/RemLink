package dbdata

import (
	"testing"
	"xorm.io/xorm"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSetDBSameInstanceKeepsLoadedConfigState(t *testing.T) {
	preIpData(t)
	defer closeIpdata()

	db := getDB()
	require.NotNil(t, db)

	ClusterConfigs.SetApplied(42, "test-hash")
	defer ClusterConfigs.SetApplied(0, "")

	SetDB(db)

	rev, hash := ClusterConfigs.Applied()
	assert.Equal(t, int64(42), rev)
	assert.Equal(t, "test-hash", hash)
}

func TestSetDBRejectsRuntimeRebind(t *testing.T) {
	preIpData(t)
	defer closeIpdata()

	original := getDB()
	e, err := xorm.NewEngine("sqlite3", ":memory:")
	require.NoError(t, err)
	defer e.Close()
	replacement := NewDB(e)

	SetDB(replacement)
	assert.Same(t, original, getDB())
}
