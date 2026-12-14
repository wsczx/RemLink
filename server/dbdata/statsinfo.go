package dbdata

import (
	"container/list"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wsczx/remlink/base"
)

const (
	LayoutTimeFormat    = "2006-01-02 15:04:05"
	LayoutTimeFormatMin = "2006-01-02 15:04"
	RealTimeMaxSize     = 120 // 实时数据最大保存条数
)

type realtimeStore struct {
	mu   sync.Mutex
	data map[string]*list.List
}

func newRealtimeStore() *realtimeStore {
	return &realtimeStore{data: map[string]*list.List{
		"online":  list.New(),
		"network": list.New(),
		"cpu":     list.New(),
		"mem":     list.New(),
	}}
}

var realtime = newRealtimeStore()

type StatsInfo struct {
	db           *DB
	RealtimeData map[string]*list.List
	Actions      []string
	Scopes       []string
}

type ScopeDetail struct {
	sTime   time.Time
	eTime   time.Time
	minutes int
	fsTime  string
	feTime  string
}

var StatsInfoIns = &StatsInfo{
	Actions:      []string{"online", "network", "cpu", "mem"},
	Scopes:       []string{"rt", "1h", "24h", "3d", "7d", "30d"},
	RealtimeData: realtime.data,
}

// 创建统计存储
func NewStatsInfo(db *DB) *StatsInfo {
	return &StatsInfo{
		db:           db,
		Actions:      []string{"online", "network", "cpu", "mem"},
		Scopes:       []string{"rt", "1h", "24h", "3d", "7d", "30d"},
		RealtimeData: realtime.data,
	}
}

func (s *StatsInfo) database() *DB {
	if s != nil && s.db != nil {
		return s.db
	}
	return getDB()
}

func (s *StatsInfo) ValidAction(action string) bool {
	return slices.Contains(s.Actions, action)
}

// 校验日期范围值
func (s *StatsInfo) ValidScope(scope string) bool {
	return slices.Contains(s.Scopes, scope)
}

// 设置实时统计数据
func (s *StatsInfo) SetRealTime(action string, val any) {
	realtime.mu.Lock()
	defer realtime.mu.Unlock()

	items := realtime.data[action]
	if items == nil {
		items = list.New()
		realtime.data[action] = items
	}
	if items.Len() >= RealTimeMaxSize {
		items.Remove(items.Front())
	}
	items.PushBack(val)
}

// 获取实时统计数据
func (s *StatsInfo) GetRealTime(action string) (res []any) {
	realtime.mu.Lock()
	defer realtime.mu.Unlock()

	items := realtime.data[action]
	if items == nil {
		return nil
	}
	for e := items.Front(); e != nil; e = e.Next() {
		res = append(res, e.Value)
	}
	return
}

// 保存数据至数据库
func (s *StatsInfo) SaveStatsInfo(so StatsOnline, sn StatsNetwork, sc StatsCpu, sm StatsMem) {
	if so.Num != 0 {
		_ = s.database().Insert(so)
	}
	if sn.Up != 0 || sn.Down != 0 {
		_ = s.database().Insert(sn)
	}
	if sc.Percent != 0 {
		_ = s.database().Insert(sc)
	}
	if sm.Percent != 0 {
		_ = s.database().Insert(sm)
	}
}

// 获取统计数据，nodeID 为空走单机视图，具体节点或 all 走节点维度汇总
func (s *StatsInfo) GetData(action string, scope string, node ...string) (res []any, err error) {
	nodeID := ""
	if len(node) > 0 {
		nodeID = strings.TrimSpace(node[0])
	}
	if scope == "rt" {
		items := s.GetRealTime(action)
		if nodeID == "" || nodeID == "all" {
			return items, nil
		}
		out := make([]any, 0, len(items))
		for _, item := range items {
			if statsNodeID(item) == nodeID {
				out = append(out, item)
			}
		}
		return out, nil
	}

	sd := s.getScopeDetail(scope)
	timeList := s.getTimeList(sd)
	res = make([]any, len(timeList))
	where := s.getStatsWhere(sd)
	if where == "" {
		return nil, errors.New("不支持的数据库类型: " + base.GetCfg().DbType)
	}
	args := []any{sd.fsTime, sd.feTime}
	if nodeID != "" && nodeID != "all" {
		where += " AND node_id = ?"
		args = append(args, nodeID)
	}

	onlineAcc := map[string]StatsOnline{}
	networkAcc := map[string]StatsNetwork{}
	cpuAcc := map[string][]float64{}
	memAcc := map[string][]float64{}
	latest := map[string]any{}

	switch action {
	case "online":
		rows := []StatsOnline{}
		_ = s.database().FindWhere(&rows, 0, 0, where, args...)
		for _, row := range rows {
			key := row.CreatedAt.Format(LayoutTimeFormatMin)
			latest[key] = row
			acc := onlineAcc[key]
			acc.Num += row.Num
			acc.NumGroups = mergeGroupValues(acc.NumGroups, row.NumGroups)
			acc.CreatedAt = row.CreatedAt
			onlineAcc[key] = acc
		}
	case "network":
		rows := []StatsNetwork{}
		_ = s.database().FindWhere(&rows, 0, 0, where, args...)
		for _, row := range rows {
			key := row.CreatedAt.Format(LayoutTimeFormatMin)
			latest[key] = row
			acc := networkAcc[key]
			acc.Up += row.Up
			acc.Down += row.Down
			acc.UpGroups = mergeGroupValues(acc.UpGroups, row.UpGroups)
			acc.DownGroups = mergeGroupValues(acc.DownGroups, row.DownGroups)
			acc.CreatedAt = row.CreatedAt
			networkAcc[key] = acc
		}
	case "cpu":
		rows := []StatsCpu{}
		_ = s.database().FindWhere(&rows, 0, 0, where, args...)
		for _, row := range rows {
			key := row.CreatedAt.Format(LayoutTimeFormatMin)
			latest[key] = row
			cpuAcc[key] = append(cpuAcc[key], row.Percent)
		}
	case "mem":
		rows := []StatsMem{}
		_ = s.database().FindWhere(&rows, 0, 0, where, args...)
		for _, row := range rows {
			key := row.CreatedAt.Format(LayoutTimeFormatMin)
			latest[key] = row
			memAcc[key] = append(memAcc[key], row.Percent)
		}
	}

	currSec := fmt.Sprintf("%02d", time.Now().Second())
	emptyAt := func(bucket string) time.Time {
		t, _ := time.ParseInLocation(LayoutTimeFormat, bucket+":"+currSec, time.Local)
		return t
	}
	for i, bucket := range timeList {
		if nodeID == "all" {
			switch action {
			case "online":
				v, ok := onlineAcc[bucket]
				if !ok {
					v.CreatedAt = emptyAt(bucket)
				}
				res[i] = v
			case "network":
				v, ok := networkAcc[bucket]
				if !ok {
					v.CreatedAt = emptyAt(bucket)
				}
				res[i] = v
			case "cpu":
				res[i] = StatsCpu{NodeID: nodeID, Percent: avgFloat(cpuAcc[bucket]), CreatedAt: emptyAt(bucket)}
			case "mem":
				res[i] = StatsMem{NodeID: nodeID, Percent: avgFloat(memAcc[bucket]), CreatedAt: emptyAt(bucket)}
			}
			continue
		}
		if mv, ok := latest[bucket]; ok {
			res[i] = mv
			continue
		}
		switch action {
		case "online":
			res[i] = StatsOnline{CreatedAt: emptyAt(bucket)}
		case "network":
			res[i] = StatsNetwork{CreatedAt: emptyAt(bucket)}
		case "cpu":
			res[i] = StatsCpu{CreatedAt: emptyAt(bucket)}
		case "mem":
			res[i] = StatsMem{CreatedAt: emptyAt(bucket)}
		}
	}
	return
}

// 获取日期范围的明细值
func (s *StatsInfo) getScopeDetail(scope string) (sd *ScopeDetail) {
	sd = &ScopeDetail{}
	t := time.Now()
	sd.eTime = time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), 59, t.Nanosecond(), time.Local)
	sd.minutes = 0
	switch scope {
	case "1h":
		sd.sTime = sd.eTime.Add(-time.Minute * 60)
		sd.minutes = 1
	case "24h":
		sd.sTime = sd.eTime.AddDate(0, 0, -1)
		sd.minutes = 5
	case "3d":
		sd.sTime = sd.eTime.AddDate(0, 0, -3)
		sd.minutes = 15
	case "7d":
		sd.sTime = sd.eTime.AddDate(0, 0, -7)
		sd.minutes = 30
	case "30d":
		sd.sTime = sd.eTime.AddDate(0, 0, -30)
		sd.minutes = 150
	}
	if sd.minutes != 0 {
		sd.sTime = sd.sTime.Add(-time.Minute * time.Duration(sd.minutes))
	}
	sd.fsTime = sd.sTime.Format(LayoutTimeFormat)
	sd.feTime = sd.eTime.Format(LayoutTimeFormat)
	return
}

// 针对日期范围进行拆解
func (s *StatsInfo) getTimeList(sd *ScopeDetail) []string {
	subSec := int64(60 * sd.minutes)
	count := (sd.eTime.Unix()-sd.sTime.Unix())/subSec - 1
	eTime := sd.eTime.Unix() - subSec
	timeLists := make([]string, count)
	for i := count - 1; i >= 0; i-- {
		timeLists[i] = time.Unix(eTime, 0).Format(LayoutTimeFormatMin)
		eTime = eTime - subSec
	}
	return timeLists
}

// 获取where条件
func (s *StatsInfo) getStatsWhere(sd *ScopeDetail) (where string) {
	where = "created_at BETWEEN ? AND ?"
	min := strconv.Itoa(sd.minutes)
	switch base.GetCfg().DbType {
	case "mysql":
		where += " AND floor(TIMESTAMPDIFF(SECOND, created_at, '" + sd.feTime + "') / 60) % " + min + " = 0"
	case "sqlite3":
		where += " AND CAST(ROUND((JULIANDAY('" + sd.feTime + "') - JULIANDAY(created_at)) * 86400) / 60 as integer) % " + min + " = 0"
	case "postgres":
		where += " AND floor((EXTRACT(EPOCH FROM '" + sd.feTime + "') - EXTRACT(EPOCH FROM created_at)) / 60) % " + min + " = 0"
	default:
		where = ""
	}
	return
}

func (s *StatsInfo) ClearStatsInfo(action string, ts string) (affected int64, err error) {
	switch action {
	case "online":
		affected, err = s.database().Engine().Where("created_at < ?", ts).Delete(&StatsOnline{})
	case "network":
		affected, err = s.database().Engine().Where("created_at < ?", ts).Delete(&StatsNetwork{})
	case "cpu":
		affected, err = s.database().Engine().Where("created_at < ?", ts).Delete(&StatsCpu{})
	case "mem":
		affected, err = s.database().Engine().Where("created_at < ?", ts).Delete(&StatsMem{})
	}
	return affected, err
}

func statsNodeID(v any) string {
	switch row := v.(type) {
	case StatsOnline:
		return row.NodeID
	case StatsNetwork:
		return row.NodeID
	case StatsCpu:
		return row.NodeID
	case StatsMem:
		return row.NodeID
	}
	return ""
}

func avgFloat(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	sum := float64(0)
	for _, v := range vals {
		sum += v
	}
	return sum / float64(len(vals))
}

func mergeGroupValues(dst, src string) string {
	if src == "" {
		return dst
	}
	var a, b map[string]int
	_ = json.Unmarshal([]byte(dst), &a)
	_ = json.Unmarshal([]byte(src), &b)
	if a == nil {
		a = map[string]int{}
	}
	for k, v := range b {
		a[k] += v
	}
	out, _ := json.Marshal(a)
	return string(out)
}
