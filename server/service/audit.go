package service

import (
	"strings"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/dbdata"
)

// 审计写入入口
type AuditLog struct{}

func NewAuditLog() *AuditLog { return &AuditLog{} }

// 写入认证结果
func (a *AuditLog) Record(log dbdata.UserActLog, userAgent string, portal ...bool) {
	dbdata.UserActLogIns.Add(log, userAgent, portal...)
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
	dbdata.UserActLogIns.Add(log, conn.UserAgent, portal...)
}
