package auth

import (
	"fmt"

	"github.com/go-ldap/ldap"
	"github.com/wsczx/remlink/base"
)

type LDAPAuth struct {
	NopChallenger
	LDAPConfig
}

func (a *LDAPAuth) Name() string { return "ldap" }

func (a *LDAPAuth) Authenticate(ctx *Context) (StepResult, error) {
	if ctx.Conn.Username == "" || len(ctx.Conn.Password) < 1 {
		return StepFail, fmt.Errorf("LDAP 用户名或密码为空")
	}

	a.Defaults()

	password := ctx.Conn.Password

	conn, err := a.Connect()
	if err != nil {
		return StepFail, fmt.Errorf("LDAP 连接失败: %w", err)
	}
	defer conn.Close()

	access, err := a.NewLDAPAccess(conn)
	if err != nil {
		return StepFail, fmt.Errorf("LDAP 访问控制初始化失败: %w", err)
	}

	sr, err := a.SearchUsers(conn, ctx.Conn.Username, []string{"displayName", "cn", "name", "memberOf", a.SearchAttr, "userAccountControl", "accountExpires", "shadowExpire"})
	if err != nil {
		return StepFail, fmt.Errorf("LDAP 查询失败: %w", err)
	}

	if len(sr.Entries) != 1 {
		if len(sr.Entries) == 0 {
			return StepFail, fmt.Errorf("LDAP 找不到用户 %s", ctx.Conn.Username)
		}
		return StepFail, fmt.Errorf("LDAP 发现多个 %s 账号", ctx.Conn.Username)
	}

	if !access.Allow(sr.Entries[0]) {
		return StepFail, fmt.Errorf("LDAP 用户 %s 不在允许的范围内", ctx.Conn.Username)
	}

	if err := CheckAccountStatus(sr); err != nil {
		return StepFail, fmt.Errorf("LDAP 用户 %s %w", ctx.Conn.Username, err)
	}

	userDN := sr.Entries[0].DN

	// 完整密码 bind
	if err := conn.Bind(userDN, password); err == nil {
		ctx.SetInfo("LDAP 认证通过")
		ctx.Conn.Nickname = ldapDisplayName(sr)
		return StepPass, nil
	}

	base.Warn("LDAP 认证失败: user=", ctx.Conn.Username)
	return StepFail, fmt.Errorf("LDAP 用户名或密码错误")
}

func ldapDisplayName(sr *ldap.SearchResult) string {
	for _, entry := range sr.Entries {
		for _, attr := range []string{"displayName", "cn", "name"} {
			if v := entry.GetAttributeValue(attr); v != "" {
				return v
			}
		}
	}
	return ""
}
