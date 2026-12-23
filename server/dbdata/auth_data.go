package dbdata

import (
	"crypto/x509"
	"encoding/json"
	"fmt"

	"github.com/wsczx/remlink/auth"
)

func (st *Users) LoginUser(name string) (auth.LoginUser, error) {
	u := &User{}
	if err := st.GetByUsername(name, u); err != nil {
		return auth.LoginUser{}, err
	}
	return auth.LoginUser{
		Username: u.Username, Status: u.Status, Type: u.Type,
		LimitTime: u.LimitTime, Groups: u.Groups, OTPKey: u.OtpSecret.String(),
		PasswordHash: u.PinCode, Nickname: u.Nickname, Phone: u.Phone,
		Email: u.Email, ForcePwd: u.ForcePwd, DisableOtp: u.DisableOtp,
	}, nil
}

func (st *Groups) Enabled(name string) (bool, error) {
	g, err := st.FindByName(name)
	if err != nil {
		return false, err
	}
	return g.Status == 1, nil
}

func (st *Groups) AuthProfile(name string) (json.RawMessage, error) {
	g, err := st.FindByName(name)
	if err != nil {
		return nil, err
	}
	return g.AuthProfile, nil
}

func (st *Groups) SSOUseDefaultBrowser(name, ssoType string) (bool, error) {
	switch ssoType {
	case "wxwork":
		cfg, err := st.GetAuthWework(name)
		if err != nil {
			return false, err
		}
		return cfg.UseDefaultBrowser, nil
	case "feishu":
		cfg, err := st.GetAuthFeishu(name)
		if err != nil {
			return false, err
		}
		return cfg.UseDefaultBrowser, nil
	case "dingtalk":
		cfg, err := st.GetAuthDingtalk(name)
		if err != nil {
			return false, err
		}
		return cfg.UseDefaultBrowser, nil
	}
	return false, fmt.Errorf("不支持的 SSO 类型: %s", ssoType)
}

func (st *Providers) Config(name, typ string) (map[string]any, error) {
	return st.ResolveConfig(name, typ)
}

func (st *Certs) Trusted(cert *x509.Certificate, deviceID string) bool {
	return st.ValidateClientCert(cert, deviceID)
}

// 组装认证数据源
func NewAuthData(db *DB) *auth.Data {
	if db == nil {
		return &auth.Data{}
	}
	return &auth.Data{
		Users:        db.Users,
		Groups:       db.Groups,
		Providers:    db.Providers,
		Certificates: db.Certs,
	}
}

var (
	_ auth.Users        = (*Users)(nil)
	_ auth.Groups       = (*Groups)(nil)
	_ auth.Providers    = (*Providers)(nil)
	_ auth.Certificates = (*Certs)(nil)
)
