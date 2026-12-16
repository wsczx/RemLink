package cron

import (
	"time"

	"github.com/wsczx/remlink/base"
)

// 清除流量结算账本
func (c *Cron) clearTrafficSettlement() {
	lifeDay, timesUp := c.isClearTime()
	if !timesUp || lifeDay <= 0 {
		return
	}
	affected, err := c.stores.Policies.ClearSettlements(time.Now().AddDate(0, 0, -lifeDay))
	base.Info("Cron ClearTrafficSettlement: ", affected, err)
}
