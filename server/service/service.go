// Package service 承载业务编排：跨聚合的流程、配置变更与会话/缓存联动
package service

import (
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/jwt"
	"github.com/wsczx/remlink/session"
)

type UserCache interface {
	Invalidate(username string)
}

type WebVPNGrants interface {
	IssueGrantToken(user *dbdata.User, portalJTI, clientIP string) (string, error)
}

// 管理域编排
type Service struct {
	authSvc      *auth.Service
	tokens       *jwt.TokenManager
	sessions     *session.SessionManager
	groups       *dbdata.GroupStore
	users        *dbdata.UserStore
	webvpn       *dbdata.WebVpnStore
	usersCache   UserCache
	webvpnGrants WebVPNGrants
	settings     *dbdata.SettingStore
	policies     *dbdata.PolicyStore
}

func New(authSvc *auth.Service, db *dbdata.DB, sessions *session.SessionManager, tokens *jwt.TokenManager, usersCache UserCache, webvpnGrants WebVPNGrants) *Service {
	return &Service{
		authSvc:      authSvc,
		tokens:       tokens,
		usersCache:   usersCache,
		webvpnGrants: webvpnGrants,
		sessions:     sessions,
		groups:       dbdata.NewGroupStore(db),
		users:        dbdata.NewUserStore(db),
		webvpn:       dbdata.NewWebVpnStore(db),
		settings:     dbdata.NewSettingStore(db),
		policies:     dbdata.NewPolicyStore(db),
	}
}
