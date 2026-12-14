package dbdata

import (
	"testing"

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
