package cron

import (
	"time"

	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
)

// 清除流量结算账本
func ClearTrafficSettlement() {
	lifeDay, timesUp := isClearTime()
	if !timesUp || lifeDay <= 0 {
		return
	}
	affected, err := dbdata.Policies.ClearSettlements(time.Now().AddDate(0, 0, -lifeDay))
	base.Info("Cron ClearTrafficSettlement: ", affected, err)
}
