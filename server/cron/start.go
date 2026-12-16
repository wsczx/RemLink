package cron

import (
	"fmt"
	"time"

	"github.com/go-co-op/gocron/v2"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
)

type UserCache interface {
	Invalidate(username string)
}

type Tables struct {
	Certs       *dbdata.CertStore
	Groups      *dbdata.GroupStore
	AdminLogs   *dbdata.AdminOpLogStore
	Audits      *dbdata.AccessAuditStore
	UserActLogs *dbdata.UserActLogProcess
	Policies    *dbdata.PolicyStore
	Settings    *dbdata.SettingStore
	StatsInfo   *dbdata.StatsInfo
	UsersCache  UserCache
}

type Cron struct {
	scheduler gocron.Scheduler
	stores    Tables
}

func New(stores Tables) (*Cron, error) {
	s, err := gocron.NewScheduler(gocron.WithLocation(time.Local))
	if err != nil {
		return nil, err
	}
	return &Cron{scheduler: s, stores: stores}, nil
}

func (c *Cron) syncUsers(sync func() []string) func() {
	return func() {
		for _, username := range sync() {
			if c.stores.UsersCache != nil {
				c.stores.UsersCache.Invalidate(username)
			}
		}
	}
}

// 注册全部定时任务并启动调度器
func (c *Cron) Start() error {
	jobs := []struct {
		name, spec string
		task       any
	}{
		{"ClearAudit", "0 * * * *", c.clearAudit},
		{"ClearStatsInfo", "0 * * * *", c.clearStatsInfo},
		{"ClearUserActLog", "0 * * * *", c.clearUserActLog},
		{"ClearAdminOpLog", "0 * * * *", c.clearAdminOpLog},
		{"ClearTrafficSettlement", "0 * * * *", c.clearTrafficSettlement},
		{"CheckAndRenewCert", "0 0 * * *", c.stores.Certs.CheckAndRenewCert},
		{"SyncLdapUsers", "0 0 * * *", c.syncUsers(c.stores.Groups.SyncLdapUsers)},
		{"SyncWXworkUsers", "0 0 * * *", c.syncUsers(c.stores.Groups.SyncWXworkUsers)},
		{"SyncFeishuUsers", "0 0 * * *", c.syncUsers(c.stores.Groups.SyncFeishuUsers)},
		{"SyncDingtalkUsers", "0 0 * * *", c.syncUsers(c.stores.Groups.SyncDingtalkUsers)},
	}
	for _, j := range jobs {
		if _, err := c.scheduler.NewJob(gocron.CronJob(j.spec, false), gocron.NewTask(j.task)); err != nil {
			return fmt.Errorf("注册定时任务 %s 失败: %w", j.name, err)
		}
	}

	c.scheduler.Start()
	return nil
}

// 关闭定时任务调度器
func (c *Cron) Stop() {
	if err := c.scheduler.Shutdown(); err != nil {
		base.Error("关闭定时任务调度器失败:", err)
	}
}
