package dbdata

import (
	"crypto/x509"
	"encoding/json"
	"fmt"

	"github.com/wsczx/remlink/auth"
)

// 认证用户查询
type AuthUsers struct{}

func (AuthUsers) Get(name string) (auth.LoginUser, error) {
	u := &User{}
	if err := Users.GetByUsername(name, u); err != nil {
		return auth.LoginUser{}, err
	}
	return auth.LoginUser{
		Username: u.Username, Status: u.Status, Type: u.Type,
		LimitTime: u.LimitTime, Groups: u.Groups, OTPKey: u.OtpSecret,
		PasswordHash: u.PinCode, Nickname: u.Nickname, Phone: u.Phone,
		Email: u.Email, ForcePwd: u.ForcePwd, DisableOtp: u.DisableOtp,
	}, nil
}

func (AuthUsers) Label(username, nickname string) string { return Users.Label(username, nickname) }

func (AuthUsers) UserNamesInGroups(groups []string) ([]string, error) {
	users, err := Users.InGroups(groups)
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
type AuthGroups struct{}

func (AuthGroups) Enabled(name string) (bool, error) {
	g, err := Groups.FindByName(name)
	if err != nil {
		return false, err
	}
	return g.Status == 1, nil
}

func (AuthGroups) AuthProfile(name string) (json.RawMessage, error) {
	g, err := Groups.FindByName(name)
	if err != nil {
		return nil, err
	}
	return g.AuthProfile, nil
}

func (AuthGroups) SSOUseDefaultBrowser(name, ssoType string) (bool, error) {
	switch ssoType {
	case "wxwork":
		cfg, err := Groups.GetAuthWework(name)
		if err != nil {
			return false, err
		}
		return cfg.UseDefaultBrowser, nil
	case "feishu":
		cfg, err := Groups.GetAuthFeishu(name)
		if err != nil {
			return false, err
		}
		return cfg.UseDefaultBrowser, nil
	case "dingtalk":
		cfg, err := Groups.GetAuthDingtalk(name)
		if err != nil {
			return false, err
		}
		return cfg.UseDefaultBrowser, nil
	}
	return false, fmt.Errorf("不支持的 SSO 类型: %s", ssoType)
}

func (AuthGroups) GetGroupNames() []string { return Groups.GetGroupNamesNormal() }

func (AuthGroups) ByName(name string) (*auth.GroupInfo, error) {
	g, err := Groups.FindByName(name)
	if err != nil {
		return nil, err
	}
	return &auth.GroupInfo{Name: g.Name, AuthProfile: g.AuthProfile}, nil
}

func (AuthGroups) HasAuthType(profile json.RawMessage, typ string) bool {
	return Groups.HasAuthType(profile, typ)
}

// 认证源配置查询
type AuthProviders struct{}

func (AuthProviders) Config(name, typ string) (map[string]any, error) {
	return Providers.ResolveConfig(name, typ)
}

func (AuthProviders) WXWorkConfig(name string) (*auth.WXWorkConfig, error) {
	cfg, err := Groups.GetAuthWework(name)
	if err != nil {
		return nil, err
	}
	return &cfg.WXWorkConfig, nil
}

func (AuthProviders) FeishuConfig(name string) (*auth.FeishuConfig, error) {
	cfg, err := Groups.GetAuthFeishu(name)
	if err != nil {
		return nil, err
	}
	return &cfg.FeishuConfig, nil
}

func (AuthProviders) DingtalkConfig(name string) (*auth.DingtalkConfig, error) {
	cfg, err := Groups.GetAuthDingtalk(name)
	if err != nil {
		return nil, err
	}
	return &cfg.DingtalkConfig, nil
}

// 证书信任查询
type AuthCertificates struct{}

func (AuthCertificates) Trusted(cert *x509.Certificate, deviceID string) bool {
	return Certs.ValidateClientCert(cert, deviceID)
}

// 组装认证数据源
func NewAuthSources() *auth.Sources {
	return &auth.Sources{
		Users:        &AuthUsers{},
		Groups:       &AuthGroups{},
		Providers:    &AuthProviders{},
		Certificates: &AuthCertificates{},
	}
}
