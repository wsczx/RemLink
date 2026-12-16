package cron

import (
	"github.com/wsczx/remlink/base"
)

// 清除访问审计日志
func (c *Cron) clearAudit() {
	lifeDay, timesUp := c.isClearTime()
	if !timesUp {
		return
	}
	// 当审计日志永久保存，则退出
	if lifeDay <= 0 {
		return
	}
	affected, err := c.tables.Audits.ClearAccessAudit(getTimeAgo(lifeDay))
	base.Info("Cron ClearAudit: ", affected, err)
}
