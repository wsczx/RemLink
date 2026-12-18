package dbdata

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/base"
)

func TestStatsInfo(t *testing.T) {
	ast := assert.New(t)

	preIpData(t)
	defer closeIpdata()

	ast.True(testDB(t).Stats.ValidAction("online"))
	ast.False(testDB(t).Stats.ValidAction("diskio"))
	ast.True(testDB(t).Stats.ValidScope("30d"))
	ast.False(testDB(t).Stats.ValidScope("60d"))

	up := uint64(100)
	down := uint64(300)
	upGroups := map[int]uint64{1: up}
	downGroups := map[int]uint64{1: down}
	numGroups := map[int]int{1: 5}
	// online
	numData, _ := json.Marshal(numGroups)
	so := StatsOnline{Num: 1, NumGroups: string(numData)}
	// network
	upData, _ := json.Marshal(upGroups)
	downData, _ := json.Marshal(downGroups)
	sn := StatsNetwork{Up: up, Down: down, UpGroups: string(upData), DownGroups: string(downData)}
	// cpu
	sc := StatsCpu{Percent: 0.3}
	// mem
	sm := StatsMem{Percent: 24.50}

	testDB(t).Stats.SetRealTime("online", so)
	testDB(t).Stats.GetRealTime("online")
	testDB(t).Stats.SaveStatsInfo(so, sn, sc, sm)

	var err error
	_, err = testDB(t).Stats.GetData("online", "1h")
	ast.Nil(err)

	_, err = testDB(t).Stats.GetData("network", "1h")
	ast.Nil(err)

	_, err = testDB(t).Stats.GetData("cpu", "1h")
	ast.Nil(err)

	_, err = testDB(t).Stats.GetData("mem", "1h")
	ast.Nil(err)

}

func TestStatsInfoAllAggregatesNodes(t *testing.T) {
	ast := assert.New(t)
	ast.Equal(`{"1":5}`, mergeGroupValues(`{"1":2}`, `{"1":3}`))
	ast.Equal(float64(30), avgFloat([]float64{20, 40}))
}

func TestStatsNodeAndAllQuery(t *testing.T) {
	ast := assert.New(t)
	preIpData(t)
	defer closeIpdata()

	sd := testDB(t).Stats.getScopeDetail("1h")
	buckets := testDB(t).Stats.getTimeList(sd)
	at, _ := time.ParseInLocation(LayoutTimeFormat, buckets[len(buckets)/2]+":00", time.Local)

	rowA := &StatsOnline{NodeID: "node-a", Num: 2, NumGroups: `{"1":2}`, CreatedAt: at}
	rowB := &StatsOnline{NodeID: "node-b", Num: 3, NumGroups: `{"1":3}`, CreatedAt: at}
	ast.NoError(getEngine().Insert(rowA))
	ast.NoError(getEngine().Insert(rowB))
	_, err := getEngine().Engine().Exec("UPDATE stats_online SET created_at = ? WHERE id = ?", at, rowA.Id)
	ast.NoError(err)
	_, err = getEngine().Engine().Exec("UPDATE stats_online SET created_at = ? WHERE id = ?", at, rowB.Id)
	ast.NoError(err)

	rows, err := testDB(t).Stats.GetData("online", "1h", "all")
	ast.NoError(err)
	allSum := 0
	for _, item := range rows {
		if row, ok := item.(StatsOnline); ok {
			allSum += row.Num
		}
	}
	ast.Equal(5, allSum)

	rows, err = testDB(t).Stats.GetData("online", "1h", "node-a")
	ast.NoError(err)
	nodeSum := 0
	for _, item := range rows {
		if row, ok := item.(StatsOnline); ok {
			nodeSum += row.Num
		}
	}
	ast.Equal(2, nodeSum)
}

func TestGetStatsWhereSupportsAllDbTypes(t *testing.T) {
	orig := *base.GetCfg()
	t.Cleanup(func() { base.SetCfgForTest(&orig) })

	s := &Stats{}
	sd := s.getScopeDetail("1d")
	for _, tc := range []struct {
		dbType string
		want   string
	}{
		{"sqlite3", "JULIANDAY"},
		{"mysql", "TIMESTAMPDIFF"},
		{"postgres", "EXTRACT"},
		{"mssql", "DATEDIFF"},
	} {
		t.Run(tc.dbType, func(t *testing.T) {
			cfg := orig
			cfg.DbType = tc.dbType
			base.SetCfgForTest(&cfg)
			where := s.getStatsWhere(sd)
			assert.Contains(t, where, "created_at BETWEEN ? AND ?")
			assert.Contains(t, where, tc.want)
		})
	}
}
