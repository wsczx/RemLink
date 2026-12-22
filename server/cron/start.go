package cron

import (
	"fmt"
	"runtime/debug"
	"time"

	"github.com/go-co-op/gocron/v2"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/webvpn"
)

type Tables struct {
	Certs        *dbdata.Certs
	Groups       *dbdata.Groups
	AdminLogs    *dbdata.AdminLogs
	Audits       *dbdata.Audits
	UserActLogs  *dbdata.UserActLogs
	Policies     *dbdata.Policies
	Settings     *dbdata.Settings
	Stats        *dbdata.Stats
	UserResolver *webvpn.UserResolver
}

type Cron struct {
	scheduler gocron.Scheduler
	tables    Tables
}

func New(tables Tables) (*Cron, error) {
	s, err := gocron.NewScheduler(gocron.WithLocation(time.Local))
	if err != nil {
		return nil, err
	}
	return &Cron{scheduler: s, tables: tables}, nil
}

func (c *Cron) syncUsers(sync func() []string) func() {
	return func() {
		for _, username := range sync() {
			if c.tables.UserResolver != nil {
				c.tables.UserResolver.Invalidate(username)
			}
		}
	}
}

// 注册全部定时任务并启动调度器
func (c *Cron) Start() error {
	jobs := []struct {
		name, spec string
		task       func()
	}{
		{"ClearAudit", "0 * * * *", c.clearAudit},
		{"ClearStatsInfo", "0 * * * *", c.clearStatsInfo},
		{"ClearUserActLog", "0 * * * *", c.clearUserActLog},
		{"ClearAdminOpLog", "0 * * * *", c.clearAdminOpLog},
		{"ClearTrafficSettlement", "0 * * * *", c.clearTrafficSettlement},
		{"CheckAndRenewCert", "0 0 * * *", c.tables.Certs.CheckAndRenewCert},
		{"SyncLdapUsers", "0 0 * * *", c.syncUsers(c.tables.Groups.SyncLdapUsers)},
		{"SyncWXworkUsers", "0 0 * * *", c.syncUsers(c.tables.Groups.SyncWXworkUsers)},
		{"SyncFeishuUsers", "0 0 * * *", c.syncUsers(c.tables.Groups.SyncFeishuUsers)},
		{"SyncDingtalkUsers", "0 0 * * *", c.syncUsers(c.tables.Groups.SyncDingtalkUsers)},
	}
	for _, j := range jobs {
		name := j.name
		task := j.task
		if _, err := c.scheduler.NewJob(gocron.CronJob(j.spec, false), gocron.NewTask(func() {
			defer func() {
				if r := recover(); r != nil {
					base.Error(fmt.Sprintf("定时任务 %s panic: %v\n%s", name, r, debug.Stack()))
				}
			}()
			task()
		})); err != nil {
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
