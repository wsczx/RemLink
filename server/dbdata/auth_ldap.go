package dbdata

import (
	"fmt"
	"strings"

	"github.com/go-ldap/ldap"
	"github.com/wsczx/remlink/auth"
)

// LDAP 认证配置（嵌入共享 LDAPConfig，Connect/SearchFilter/SearchUsers 等方法由嵌入体提供）
type AuthLdap struct {
	db *DB
	auth.LDAPConfig
}

// 从 LDAP 同步用户到本地数据库
func (a *AuthLdap) SaveUsers(g *Group) ([]string, error) {
	l, err := a.Connect()
	if err != nil {
		return nil, err
	}
	defer l.Close()

	access, err := a.NewLDAPAccess(l)
	if err != nil {
		return nil, err
	}

	sr, err := a.SearchUsers(l, "", []string{
		"displayName", "mail", "telephoneNumber", "mobile", "memberOf",
		"userAccountControl", "accountExpires", "shadowExpire", a.SearchAttr,
	})
	if err != nil {
		return nil, err
	}
	if len(sr.Entries) == 0 {
		return nil, fmt.Errorf("LDAP 搜索到的用户列表为空（可能连接失败、base DN 配置错误或搜索权限不足），组: %s", g.Name)
	}

	ldapPhone := func(entry *ldap.Entry) string {
		if v := entry.GetAttributeValue("telephoneNumber"); v != "" {
			return v
		}
		return entry.GetAttributeValue("mobile")
	}

	needOTP := a.EnableOtp || a.db.Groups.HasAuthType(g.AuthProfile, "otp")
	remote := make(map[string]RemoteUser)
	for _, entry := range sr.Entries {
		if !access.Allow(entry) {
			continue
		}
		if a.SyncUserStatus {
			if err := auth.CheckAccountStatus(&ldap.SearchResult{Entries: []*ldap.Entry{entry}}); err != nil {
				continue
			}
		}
		id := entry.GetAttributeValue(a.SearchAttr)
		if strings.HasSuffix(id, "$") {
			continue
		}
		remote[id] = RemoteUser{
			ID:    id,
			Name:  entry.GetAttributeValue("displayName"),
			Phone: ldapPhone(entry),
			Email: entry.GetAttributeValue("mail"),
		}
	}

	if len(remote) == 0 {
		return nil, fmt.Errorf("LDAP 用户全部被筛选规则过滤，组: %s（请检查部门/组/用户配置）", g.Name)
	}
	return syncUsers(a.db.Users, g, "ldap", "LDAP", remote, needOTP, nil, true)
}

// 从 Group 的 AuthProfile 中通过 Provider 名称解析 LDAP 配置
func (st *Groups) ResolveLdapConfig(g *Group) (*AuthLdap, error) {
	cfg, err := resolveProviderConfig(st.db, g, "ldap", "LDAP")
	if err != nil {
		return nil, err
	}

	result := &AuthLdap{db: st.db}
	if err := auth.GetProviderConfigFromMap(cfg, &result.LDAPConfig); err != nil {
		return nil, err
	}
	result.Defaults()
	return result, nil
}

// 同步所有 LDAP 认证源用户（按各 LDAP 认证源的 sync_users 独立控制）
func (st *Groups) SyncLdapUsers() []string {
	return syncSourceUsers(st.db, syncSource{
		authType: "ldap",
		name:     "LDAP",
		resolve: func(g *Group) (bool, func(*Group) ([]string, error), error) {
			cfg, err := st.ResolveLdapConfig(g)
			if err != nil {
				return false, nil, err
			}
			return cfg.SyncUsers, cfg.SaveUsers, nil
		},
	})
}
