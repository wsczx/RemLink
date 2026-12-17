package auth

import (
	"crypto/x509"
	"encoding/json"
	"errors"

	"github.com/wsczx/remlink/pkg/utils"
)

// 内存用户查询
type fakeUsers struct {
	users map[string]LoginUser
}

func (f *fakeUsers) LoginUser(name string) (LoginUser, error) {
	u, ok := f.users[name]
	if !ok {
		return LoginUser{}, utils.ErrNotFound
	}
	return u, nil
}

func (f *fakeUsers) Label(username, nickname string) string {
	if nickname != "" {
		return username + "(" + nickname + ")"
	}
	return username
}

// 内存组查询
type fakeGroups struct {
	profiles map[string]json.RawMessage
	enabled  map[string]bool
	external map[string]bool // key = 组名+ssoType，标记使用默认浏览器
}

func (f *fakeGroups) Enabled(name string) (bool, error) {
	if e, ok := f.enabled[name]; ok {
		return e, nil
	}
	return false, errors.New("组不存在")
}

func (f *fakeGroups) AuthProfile(name string) (json.RawMessage, error) {
	p, ok := f.profiles[name]
	if !ok {
		return nil, errors.New("组不存在")
	}
	return p, nil
}

func (f *fakeGroups) SSOUseDefaultBrowser(name, ssoType string) (bool, error) {
	return f.external[name+ssoType], nil
}

// 内存认证源配置
type fakeProviders struct {
	cfg map[string]map[string]any
}

func (f *fakeProviders) Config(name, typ string) (map[string]any, error) {
	m, ok := f.cfg[name]
	if !ok {
		return nil, errors.New("认证源不存在")
	}
	return m, nil
}

// 内存证书信任查询
type fakeCertificates struct {
	trusted map[string]bool // key = subject common name + deviceID
}

func (f *fakeCertificates) Trusted(cert *x509.Certificate, deviceID string) bool {
	return f.trusted[cert.Subject.CommonName+":"+deviceID]
}

func buildData(users *fakeUsers, groups *fakeGroups, providers *fakeProviders, certs *fakeCertificates) *Data {
	if users == nil {
		users = &fakeUsers{users: map[string]LoginUser{}}
	}
	if groups == nil {
		groups = &fakeGroups{profiles: map[string]json.RawMessage{}, enabled: map[string]bool{}}
	}
	if providers == nil {
		providers = &fakeProviders{cfg: map[string]map[string]any{}}
	}
	if certs == nil {
		certs = &fakeCertificates{trusted: map[string]bool{}}
	}
	return &Data{Users: users, Groups: groups, Providers: providers, Certificates: certs}
}
