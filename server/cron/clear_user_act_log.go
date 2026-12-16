package cron

import (
	"github.com/wsczx/remlink/base"
)

// 清除用户活动日志
func (c *Cron) clearUserActLog() {
	lifeDay, timesUp := c.isClearTime()
	if !timesUp {
		return
	}
	// 当审计日志永久保存时，则退出
	if lifeDay <= 0 {
		return
	}
	affected, err := c.tables.UserActLogs.ClearUserActLog(getTimeAgo(lifeDay))
	base.Info("Cron ClearUserActLog: ", affected, err)
}
