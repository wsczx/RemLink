package dbdata

import "github.com/wsczx/remlink/session"

// 会话审计投递
type SessionAudit struct{}

func (SessionAudit) Emit(log session.ActLog, userAgent string) {
	UserActLogIns.Add(UserActLog{
		Username: log.Username, Nickname: log.Nickname, GroupName: log.GroupName,
		IpAddr: log.IpAddr, RemoteAddr: log.RemoteAddr, Os: log.Os,
		DeviceType: log.DeviceType, PlatformVersion: log.PlatformVersion,
		Status: log.Status, Info: log.Info,
	}, userAgent)
}

func (SessionAudit) LogoutReason(code uint8) string {
	return UserActLogIns.GetInfoOpsById(code)
}
