package session

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	"github.com/shirou/gopsutil/cpu"
	"github.com/shirou/gopsutil/mem"
)

const (
	StatsCycleSec = 10 // 统计周期（秒）
	AddCycleSec   = 60 // 记录到数据表周期（秒）
)

func (m *SessionManager) saveStatsInfo(ctx context.Context) {
	go func() {
		tick := time.NewTicker(time.Second * StatsCycleSec)
		defer tick.Stop()
		count := 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				up := uint64(0)
				down := uint64(0)
				upGroups := make(map[int]uint64)
				downGroups := make(map[int]uint64)
				numGroups := make(map[int]int)
				onlineNum := 0
				m.Range(func(v *Session) {
					v.mux.Lock()
					if v.IsActive && v.CSess.ConnSettings != nil {
						// 在线人数
						onlineNum += 1
						numGroups[v.CSess.ConnSettings.GroupId] += 1
						// 网络吞吐
						userUp := v.CSess.BandwidthUpPeriod.Load()
						userDown := v.CSess.BandwidthDownPeriod.Load()
						if userUp > 0 {
							upGroups[v.CSess.ConnSettings.GroupId] += userUp
						}
						if userDown > 0 {
							downGroups[v.CSess.ConnSettings.GroupId] += userDown
						}
						up += userUp
						down += userDown
					}
					v.mux.Unlock()
				})

				numData, _ := json.Marshal(numGroups)
				upData, _ := json.Marshal(upGroups)
				downData, _ := json.Marshal(downGroups)
				count++
				save := count*StatsCycleSec >= AddCycleSec
				if save {
					count = 0
				}
				if m.sources != nil && m.sources.Metrics != nil {
					m.sources.Metrics.Update(save, StatsSample{
						At:     time.Now().Unix(),
						Online: strconv.Itoa(onlineNum), NumGroups: string(numData),
						Up: up, Down: down,
						UpGroups: string(upData), DownGroups: string(downData),
						CpuPercent: getCpuPercent(), MemPercent: getMemPercent(),
					})
				}
			}
		}
	}()
}

func getCpuPercent() float64 {
	cpuUsedPercent, err := cpu.Percent(0, false)
	if err != nil || len(cpuUsedPercent) == 0 {
		return 0
	}
	percent := cpuUsedPercent[0]
	if percent == 0 {
		percent = 1
	}
	return decimal(percent)
}

func getMemPercent() float64 {
	m, err := mem.VirtualMemory()
	if err != nil {
		return 0
	}
	return decimal(m.UsedPercent)
}

func decimal(f float64) float64 {
	i := int(f * 100)
	return float64(i) / 100
}
