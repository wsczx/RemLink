// P3 删除
package dbdata

import (
	"crypto/x509"
	"encoding/json"
	"fmt"

	"github.com/wsczx/remlink/auth"
)

type AuthUsersAdapter struct{}

func (a *AuthUsersAdapter) Get(name string) (auth.LoginUser, error) {
	u := &User{}
	if err := Users.GetByUsername(name, u); err != nil {
		return auth.LoginUser{}, err
	}
	return loginUserFromUser(u), nil
}

func (a *AuthUsersAdapter) Label(username, nickname string) string {
	return Users.Label(username, nickname)
}

func (a *AuthUsersAdapter) UserNamesInGroups(groupNames []string) ([]string, error) {
	users, err := Users.InGroups(groupNames)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(users))
	for _, u := range users {
		names = append(names, u.Username)
	}
	return names, nil
}

func loginUserFromUser(u *User) auth.LoginUser {
	return auth.LoginUser{
		Username:     u.Username,
		Status:       u.Status,
		Type:         u.Type,
		LimitTime:    u.LimitTime,
		Groups:       u.Groups,
		OTPKey:       u.OtpSecret,
		PasswordHash: u.PinCode,
		Nickname:     u.Nickname,
		Phone:        u.Phone,
		Email:        u.Email,
		ForcePwd:     u.ForcePwd,
		DisableOtp:   u.DisableOtp,
	}
}

type AuthGroupsAdapter struct{}

func (a *AuthGroupsAdapter) Enabled(name string) (bool, error) {
	g, err := Groups.ByName(name)
	if err != nil {
		return false, err
	}
	return g.Status == 1, nil
}

func (a *AuthGroupsAdapter) AuthProfile(name string) (json.RawMessage, error) {
	g, err := Groups.ByName(name)
	if err != nil {
		return nil, err
	}
	return g.AuthProfile, nil
}

func (a *AuthGroupsAdapter) SSOUseDefaultBrowser(name, ssoType string) (bool, error) {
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

func (a *AuthGroupsAdapter) GetGroupNames() []string {
	return Groups.GetGroupNamesNormal()
}

func (a *AuthGroupsAdapter) ByName(name string) (*auth.GroupInfo, error) {
	g, err := Groups.ByName(name)
	if err != nil {
		return nil, err
	}
	return &auth.GroupInfo{Name: g.Name, AuthProfile: g.AuthProfile}, nil
}

func (a *AuthGroupsAdapter) HasAuthType(authProfile json.RawMessage, authType string) bool {
	return Groups.HasAuthType(authProfile, authType)
}

type AuthProvidersAdapter struct{}

func (a *AuthProvidersAdapter) Config(name, typ string) (map[string]any, error) {
	return Providers.ResolveConfig(name, typ)
}

func (a *AuthProvidersAdapter) WXWorkConfig(name string) (*auth.WXWorkConfig, error) {
	cfg, err := Groups.GetAuthWework(name)
	if err != nil {
		return nil, err
	}
	return &cfg.WXWorkConfig, nil
}

func (a *AuthProvidersAdapter) FeishuConfig(name string) (*auth.FeishuConfig, error) {
	cfg, err := Groups.GetAuthFeishu(name)
	if err != nil {
		return nil, err
	}
	return &cfg.FeishuConfig, nil
}

func (a *AuthProvidersAdapter) DingtalkConfig(name string) (*auth.DingtalkConfig, error) {
	cfg, err := Groups.GetAuthDingtalk(name)
	if err != nil {
		return nil, err
	}
	return &cfg.DingtalkConfig, nil
}

type AuthCertificatesAdapter struct{}

func (a *AuthCertificatesAdapter) Trusted(cert *x509.Certificate, deviceID string) bool {
	return Certs.ValidateClientCert(cert, deviceID)
}
