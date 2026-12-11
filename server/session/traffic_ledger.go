package session

import (
	"sync"
	"sync/atomic"

	"github.com/wsczx/remlink/base"
)

// 管理连接累计流量与已结算游标
type TrafficLedger struct {
	mu      sync.Mutex
	up      atomic.Uint64
	down    atomic.Uint64
	settled uint64
}

// 累加本周期流量到会话累计值
func (l *TrafficLedger) Add(up, down uint64) {
	if l == nil {
		return
	}
	l.up.Add(up)
	l.down.Add(down)
}

// 返回会话累计上下行流量
func (l *TrafficLedger) Total() (uint64, uint64) {
	if l == nil {
		return 0, 0
	}
	return l.up.Load(), l.down.Load()
}

// 将未结算流量写入账本
func (l *TrafficLedger) Settle(sessionToken, period, username string, policies Policies) {
	if l == nil || policies == nil || username == "" {
		return
	}
	up, down := l.Total()
	total := up + down
	l.mu.Lock()
	defer l.mu.Unlock()
	if total <= l.settled {
		return
	}
	delta := int64(total - l.settled)
	if err := policies.AddSettlement(sessionToken, period, username, int64(total), delta); err != nil {
		base.Error("流量结算失败:", username, err)
		return
	}
	l.settled = total
}
