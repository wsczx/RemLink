package dbdata

import (
	"strconv"
	"time"

	"github.com/wsczx/remlink/session"
)

// 会话统计投递
type SessionMetrics struct{}

func (SessionMetrics) Update(save bool, s session.StatsSample) {
	at := time.Unix(s.At, 0)
	n, _ := strconv.Atoi(s.Online)
	so := StatsOnline{Num: n, NumGroups: s.NumGroups, CreatedAt: at}
	sn := StatsNetwork{
		Up: s.Up, Down: s.Down, UpGroups: s.UpGroups, DownGroups: s.DownGroups, CreatedAt: at,
	}
	sc := StatsCpu{Percent: s.CpuPercent, CreatedAt: at}
	sm := StatsMem{Percent: s.MemPercent, CreatedAt: at}
	StatsInfoIns.SetRealTime("online", so)
	StatsInfoIns.SetRealTime("network", sn)
	StatsInfoIns.SetRealTime("cpu", sc)
	StatsInfoIns.SetRealTime("mem", sm)
	if save {
		StatsInfoIns.SaveStatsInfo(so, sn, sc, sm)
	}
}
