package cron

import (
	"github.com/wsczx/remlink/base"
)

// 清除管理员操作日志
func (c *Cron) clearAdminOpLog() {
	lifeDay, timesUp := c.isClearTime()
	if !timesUp {
		return
	}
	// 当审计日志永久保存时，则退出
	if lifeDay <= 0 {
		return
	}
	affected, err := c.stores.AdminLogs.ClearAdminOpLog(getTimeAgo(lifeDay))
	base.Info("Cron ClearAdminOpLog: ", affected, err)
}
