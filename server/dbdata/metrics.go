package dbdata

import (
	"strconv"
	"sync"
	"time"

	"github.com/wsczx/remlink/session"
)

// 会话统计投递
type SessionMetrics struct {
	stats    *StatsInfo
	nodeIDMu sync.RWMutex
	nodeID   string
}

func (s *SessionMetrics) SetNodeID(id string) {
	s.nodeIDMu.Lock()
	s.nodeID = id
	s.nodeIDMu.Unlock()
}

func newSessionMetrics(stores *Stores, nodeID ...string) *SessionMetrics {
	id := ""
	if len(nodeID) > 0 {
		id = nodeID[0]
	}
	if stores == nil {
		return &SessionMetrics{stats: StatsInfoIns, nodeID: id}
	}
	return &SessionMetrics{stats: stores.StatsInfo, nodeID: id}
}

func (s *SessionMetrics) Update(save bool, sample session.StatsSample) {
	at := time.Unix(sample.At, 0)
	n, _ := strconv.Atoi(sample.Online)
	nodeID := sample.NodeID
	if nodeID == "" {
		s.nodeIDMu.RLock()
		nodeID = s.nodeID
		s.nodeIDMu.RUnlock()
	}
	so := StatsOnline{NodeID: nodeID, Num: n, NumGroups: sample.NumGroups, CreatedAt: at}
	sn := StatsNetwork{
		NodeID: nodeID, Up: sample.Up, Down: sample.Down, UpGroups: sample.UpGroups, DownGroups: sample.DownGroups, CreatedAt: at,
	}
	sc := StatsCpu{NodeID: nodeID, Percent: sample.CpuPercent, CreatedAt: at}
	sm := StatsMem{NodeID: nodeID, Percent: sample.MemPercent, CreatedAt: at}
	s.stats.SetRealTime("online", so)
	s.stats.SetRealTime("network", sn)
	s.stats.SetRealTime("cpu", sc)
	s.stats.SetRealTime("mem", sm)
	if save {
		s.stats.SaveStatsInfo(so, sn, sc, sm)
	}
}
