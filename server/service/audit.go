package service

import (
	"strings"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/dbdata"
)

// 审计写入入口
type AuditLog struct {
	logs *dbdata.UserActLogProcess
}

func NewAuditLog(logs *dbdata.UserActLogProcess) *AuditLog { return &AuditLog{logs: logs} }

// 写入认证结果
func (a *AuditLog) Record(log dbdata.UserActLog, userAgent string, portal ...bool) {
	a.logs.Add(log, userAgent, portal...)
}

// 写入认证失败
func (a *AuditLog) RecordFail(conn auth.ConnInfo, info string, portal ...bool) {
	log := dbdata.UserActLog{
		Username:        conn.Username,
		RemoteAddr:      conn.RemoteAddr,
		Status:          dbdata.UserAuthFail,
		Info:            info,
		DeviceType:      conn.DeviceType,
		PlatformVersion: conn.PlatformVer,
	}
	if strings.Contains(info, "锁定") {
		log.IsLockedFail = true
	}
	a.logs.Add(log, conn.UserAgent, portal...)
}
