// Package service 承载业务编排：跨聚合的流程、配置变更与会话/缓存联动
package service

import (
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/jwt"
	"github.com/wsczx/remlink/session"
)

// 管理域编排
type Service struct {
	sessions *session.SessionManager
	groups   *dbdata.GroupStore
	users    *dbdata.UserStore
	webvpn   *dbdata.WebVpnStore
	settings *dbdata.SettingStore
	policies *dbdata.PolicyStore
}

func New(db *dbdata.DB, sessions *session.SessionManager) *Service {
	return &Service{
		sessions: sessions,
		groups:   dbdata.NewGroupStore(db),
		users:    dbdata.NewUserStore(db),
		webvpn:   dbdata.NewWebVpnStore(db),
		settings: dbdata.NewSettingStore(db),
		policies: dbdata.NewPolicyStore(db),
	}
}

func (s *Service) RevokeJwt(username string) int {
	return jwt.RevokeSubjectJwt(username)
}
