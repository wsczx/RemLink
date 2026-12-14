package dbdata

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestStatsInfo(t *testing.T) {
	ast := assert.New(t)

	preIpData(t)
	defer closeIpdata()

	ast.True(StatsInfoIns.ValidAction("online"))
	ast.False(StatsInfoIns.ValidAction("diskio"))
	ast.True(StatsInfoIns.ValidScope("30d"))
	ast.False(StatsInfoIns.ValidScope("60d"))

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

	StatsInfoIns.SetRealTime("online", so)
	StatsInfoIns.GetRealTime("online")
	StatsInfoIns.SaveStatsInfo(so, sn, sc, sm)

	var err error
	_, err = StatsInfoIns.GetData("online", "1h")
	ast.Nil(err)

	_, err = StatsInfoIns.GetData("network", "1h")
	ast.Nil(err)

	_, err = StatsInfoIns.GetData("cpu", "1h")
	ast.Nil(err)

	_, err = StatsInfoIns.GetData("mem", "1h")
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

	sd := StatsInfoIns.getScopeDetail("1h")
	buckets := StatsInfoIns.getTimeList(sd)
	at, _ := time.ParseInLocation(LayoutTimeFormat, buckets[len(buckets)/2]+":00", time.Local)

	rowA := &StatsOnline{NodeID: "node-a", Num: 2, NumGroups: `{"1":2}`, CreatedAt: at}
	rowB := &StatsOnline{NodeID: "node-b", Num: 3, NumGroups: `{"1":3}`, CreatedAt: at}
	ast.NoError(getDB().Insert(rowA))
	ast.NoError(getDB().Insert(rowB))
	_, err := getDB().Engine().Exec("UPDATE stats_online SET created_at = ? WHERE id = ?", at, rowA.Id)
	ast.NoError(err)
	_, err = getDB().Engine().Exec("UPDATE stats_online SET created_at = ? WHERE id = ?", at, rowB.Id)
	ast.NoError(err)

	rows, err := StatsInfoIns.GetData("online", "1h", "all")
	ast.NoError(err)
	allSum := 0
	for _, item := range rows {
		if row, ok := item.(StatsOnline); ok {
			allSum += row.Num
		}
	}
	ast.Equal(5, allSum)

	rows, err = StatsInfoIns.GetData("online", "1h", "node-a")
	ast.NoError(err)
	nodeSum := 0
	for _, item := range rows {
		if row, ok := item.(StatsOnline); ok {
			nodeSum += row.Num
		}
	}
	ast.Equal(2, nodeSum)
}
