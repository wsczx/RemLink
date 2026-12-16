package dbdata

import "github.com/wsczx/remlink/session"

// 会话审计投递
type SessionAudit struct{ logs *UserActLogProcess }

func newSessionAudit(stores *Stores) *SessionAudit {
	if stores == nil {
		return &SessionAudit{logs: UserActLogIns}
	}
	return &SessionAudit{logs: stores.UserActLogs}
}

func (s SessionAudit) Emit(log session.ActLog, userAgent string) {
	s.logs.Add(UserActLog{
		Username: log.Username, Nickname: log.Nickname, GroupName: log.GroupName,
		IpAddr: log.IpAddr, RemoteAddr: log.RemoteAddr, Os: log.Os,
		DeviceType: log.DeviceType, PlatformVersion: log.PlatformVersion,
		Status: log.Status, Info: log.Info,
	}, userAgent)
}

func (s SessionAudit) LogoutReason(code uint8) string {
	return s.logs.GetInfoOpsById(code)
}
