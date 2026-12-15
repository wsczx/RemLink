package dbdata

import (
	"crypto/x509"
	"encoding/json"
	"fmt"

	"github.com/wsczx/remlink/auth"
)

// 认证用户查询
type AuthUsers struct{ db *DB }

func (a AuthUsers) users() *UserStore {
	if a.db == nil {
		panic("dbdata auth source unbound")
	}
	return NewUserStore(a.db)
}

func (a AuthUsers) Get(name string) (auth.LoginUser, error) {
	u := &User{}
	if err := a.users().GetByUsername(name, u); err != nil {
		return auth.LoginUser{}, err
	}
	return auth.LoginUser{
		Username: u.Username, Status: u.Status, Type: u.Type,
		LimitTime: u.LimitTime, Groups: u.Groups, OTPKey: u.OtpSecret,
		PasswordHash: u.PinCode, Nickname: u.Nickname, Phone: u.Phone,
		Email: u.Email, ForcePwd: u.ForcePwd, DisableOtp: u.DisableOtp,
	}, nil
}

func (a AuthUsers) Label(username, nickname string) string {
	return a.users().Label(username, nickname)
}

func (a AuthUsers) UserNamesInGroups(groups []string) ([]string, error) {
	users, err := a.users().InGroups(groups)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(users))
	for _, u := range users {
		names = append(names, u.Username)
	}
	return names, nil
}

// 认证组查询
type AuthGroups struct{ db *DB }

func (a AuthGroups) groups() *GroupStore {
	if a.db == nil {
		panic("dbdata auth source unbound")
	}
	return NewGroupStore(a.db)
}

func (a AuthGroups) Enabled(name string) (bool, error) {
	g, err := a.groups().FindByName(name)
	if err != nil {
		return false, err
	}
	return g.Status == 1, nil
}

func (a AuthGroups) AuthProfile(name string) (json.RawMessage, error) {
	g, err := a.groups().FindByName(name)
	if err != nil {
		return nil, err
	}
	return g.AuthProfile, nil
}

func (a AuthGroups) SSOUseDefaultBrowser(name, ssoType string) (bool, error) {
	switch ssoType {
	case "wxwork":
		cfg, err := a.groups().GetAuthWework(name)
		if err != nil {
			return false, err
		}
		return cfg.UseDefaultBrowser, nil
	case "feishu":
		cfg, err := a.groups().GetAuthFeishu(name)
		if err != nil {
			return false, err
		}
		return cfg.UseDefaultBrowser, nil
	case "dingtalk":
		cfg, err := a.groups().GetAuthDingtalk(name)
		if err != nil {
			return false, err
		}
		return cfg.UseDefaultBrowser, nil
	}
	return false, fmt.Errorf("不支持的 SSO 类型: %s", ssoType)
}

func (a AuthGroups) GetGroupNames() []string { return a.groups().GetGroupNamesNormal() }

func (a AuthGroups) ByName(name string) (*auth.GroupInfo, error) {
	g, err := a.groups().FindByName(name)
	if err != nil {
		return nil, err
	}
	return &auth.GroupInfo{Name: g.Name, AuthProfile: g.AuthProfile}, nil
}

func (a AuthGroups) HasAuthType(profile json.RawMessage, typ string) bool {
	return a.groups().HasAuthType(profile, typ)
}

// 认证源配置查询
type AuthProviders struct{ db *DB }

func (a AuthProviders) providers() *ProviderStore {
	if a.db == nil {
		panic("dbdata auth source unbound")
	}
	return NewProviderStore(a.db)
}

func (a AuthProviders) groups() *GroupStore {
	if a.db == nil {
		panic("dbdata auth source unbound")
	}
	return NewGroupStore(a.db)
}

func (a AuthProviders) Config(name, typ string) (map[string]any, error) {
	return a.providers().ResolveConfig(name, typ)
}

func (a AuthProviders) WXWorkConfig(name string) (*auth.WXWorkConfig, error) {
	cfg, err := a.groups().GetAuthWework(name)
	if err != nil {
		return nil, err
	}
	return &cfg.WXWorkConfig, nil
}

func (a AuthProviders) FeishuConfig(name string) (*auth.FeishuConfig, error) {
	cfg, err := a.groups().GetAuthFeishu(name)
	if err != nil {
		return nil, err
	}
	return &cfg.FeishuConfig, nil
}

func (a AuthProviders) DingtalkConfig(name string) (*auth.DingtalkConfig, error) {
	cfg, err := a.groups().GetAuthDingtalk(name)
	if err != nil {
		return nil, err
	}
	return &cfg.DingtalkConfig, nil
}

// 证书信任查询
type AuthCertificates struct{ db *DB }

func (a AuthCertificates) certs() *CertStore {
	if a.db == nil {
		panic("dbdata auth source unbound")
	}
	return NewCertStore(a.db)
}

func (a AuthCertificates) Trusted(cert *x509.Certificate, deviceID string) bool {
	return a.certs().ValidateClientCert(cert, deviceID)
}

// 组装认证数据源
func NewAuthSources(db *DB) *auth.Sources {
	return &auth.Sources{
		Users:        &AuthUsers{db: db},
		Groups:       &AuthGroups{db: db},
		Providers:    &AuthProviders{db: db},
		Certificates: &AuthCertificates{db: db},
	}
}
