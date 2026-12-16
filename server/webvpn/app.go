package webvpn

import (
	"net/url"
	"strings"

	"slices"

	"github.com/wsczx/remlink/dbdata"
)

type AppRecords interface {
	GetAppByName(name string) (*dbdata.WebVpnApp, error)
	EnabledApps() ([]dbdata.WebVpnApp, error)
	InvalidateAppCache()
	UserAllowed(app *dbdata.WebVpnApp, user *dbdata.User) bool
}

type AppStore struct{ records AppRecords }

func NewAppStore(records AppRecords) *AppStore {
	return &AppStore{records: records}
}

// 注入应用数据来源
func (s *AppStore) SetRecords(records AppRecords) {
	if records != nil {
		s.records = records
	}
}

// 按名称查找应用
func (s *AppStore) GetByName(name string) (*dbdata.WebVpnApp, error) {
	return s.records.GetAppByName(name)
}

// 配置变更后失效缓存
func (s *AppStore) Invalidate() {
	s.records.InvalidateAppCache()
}

// 返回用户可访问的启用应用
func (s *AppStore) ForUser(user *dbdata.User) ([]dbdata.WebVpnApp, error) {
	apps, err := s.records.EnabledApps()
	if err != nil {
		return nil, err
	}
	userGroups := make(map[string]bool, len(user.Groups))
	for _, g := range user.Groups {
		userGroups[g] = true
	}
	var byGroup, byUser, fallback []dbdata.WebVpnApp
	for _, a := range apps {
		if len(a.Groups) == 0 {
			fallback = append(fallback, a)
			continue
		}
		matched := false
		for _, g := range a.Groups {
			if userGroups[g] {
				byGroup = append(byGroup, a)
				matched = true
				break
			}
		}
		if matched {
			continue
		}
		if slices.Contains(a.Users, user.Username) {
			byUser = append(byUser, a)
		}
	}
	seen := make(map[int]bool)
	result := make([]dbdata.WebVpnApp, 0)
	for _, a := range append(append(byGroup, byUser...), fallback...) {
		if seen[a.Id] {
			continue
		}
		seen[a.Id] = true
		if !s.records.UserAllowed(&a, user) {
			continue
		}
		result = append(result, a)
	}
	return result, nil
}

// 判断用户是否有权访问应用
func (s *AppStore) UserAllowed(app *dbdata.WebVpnApp, user *dbdata.User) bool {
	return s.records.UserAllowed(app, user)
}

// 判断跨域来源是否在应用白名单内
func (s *AppStore) CorsOriginAllowed(app *dbdata.WebVpnApp, origin string) bool {
	if app == nil || !app.AllowCrossSite || origin == "" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	key := strings.ToLower(u.Scheme + "://" + u.Host)
	for _, allowed := range app.CorsAllowedOrigins {
		v, err := url.Parse(strings.TrimSpace(allowed))
		if err == nil && strings.ToLower(v.Scheme+"://"+v.Host) == key {
			return true
		}
	}
	return false
}
