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

type Stores struct {
	Groups   *dbdata.GroupStore
	Users    *dbdata.UserStore
	WebVpn   *dbdata.WebVpnStore
	Settings *dbdata.SettingStore
	Policies *dbdata.PolicyStore
}

func New(authSvc *auth.Service, stores Stores, sessions *session.SessionManager, tokens *jwt.TokenManager, usersCache UserCache, webvpnGrants WebVPNGrants) *Service {
	if stores.Groups == nil || stores.Users == nil || stores.WebVpn == nil ||
		stores.Settings == nil || stores.Policies == nil {
		panic("service stores unbound")
	}
	return &Service{
		authSvc:      authSvc,
		tokens:       tokens,
		usersCache:   usersCache,
		webvpnGrants: webvpnGrants,
		sessions:     sessions,
		groups:       stores.Groups,
		users:        stores.Users,
		webvpn:       stores.WebVpn,
		settings:     stores.Settings,
		policies:     stores.Policies,
	}
}
