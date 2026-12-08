package dbdata

import (
	"strconv"
	"time"

	"github.com/wsczx/remlink/session"
)

// 会话统计投递
type SessionMetrics struct{ stats *StatsInfo }

func newSessionMetrics(db *DB) *SessionMetrics {
	if db == nil {
		return &SessionMetrics{stats: StatsInfoIns}
	}
	return &SessionMetrics{stats: NewStatsInfo(db)}
}

func (s SessionMetrics) Update(save bool, sample session.StatsSample) {
	at := time.Unix(sample.At, 0)
	n, _ := strconv.Atoi(sample.Online)
	so := StatsOnline{Num: n, NumGroups: sample.NumGroups, CreatedAt: at}
	sn := StatsNetwork{
		Up: sample.Up, Down: sample.Down, UpGroups: sample.UpGroups, DownGroups: sample.DownGroups, CreatedAt: at,
	}
	sc := StatsCpu{Percent: sample.CpuPercent, CreatedAt: at}
	sm := StatsMem{Percent: sample.MemPercent, CreatedAt: at}
	s.stats.SetRealTime("online", so)
	s.stats.SetRealTime("network", sn)
	s.stats.SetRealTime("cpu", sc)
	s.stats.SetRealTime("mem", sm)
	if save {
		s.stats.SaveStatsInfo(so, sn, sc, sm)
	}
}
