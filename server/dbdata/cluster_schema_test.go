package dbdata

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStatsTablesCarryNodeDimension(t *testing.T) {
	ast := assert.New(t)
	preIpData(t)
	defer closeIpdata()

	metas, err := getDB().Engine().DBMetas()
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
