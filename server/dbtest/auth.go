package dbtest

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"slices"
	"sort"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/pkg/utils"
)

// FakeUsers 是 auth.Users 的内存实现（仅供测试）
type FakeUsers struct {
	byName map[string]auth.LoginUser
}

func NewUsers(list ...auth.LoginUser) *FakeUsers {
	f := &FakeUsers{byName: make(map[string]auth.LoginUser, len(list))}
	for _, u := range list {
		f.byName[u.Username] = u
	}
	return f
}

func (f *FakeUsers) Get(name string) (auth.LoginUser, error) {
	u, ok := f.byName[name]
	if !ok {
		return auth.LoginUser{}, utils.ErrNotFound
	}
	return u, nil
}

func (f *FakeUsers) Label(username, nickname string) string {
	if nickname != "" {
		return username + "(" + nickname + ")"
	}
	return username
}

func (f *FakeUsers) UserNamesInGroups(groupNames []string) ([]string, error) {
	names := make([]string, 0, len(f.byName))
	for name, u := range f.byName {
		for _, g := range u.Groups {
			if slices.Contains(groupNames, g) {
				names = append(names, name)
				break
			}
		}
	}
	sort.Strings(names)
	return names, nil
}

// FakeGroups 是 auth.Groups 的内存实现（仅供测试）
type FakeGroups struct {
	Profiles map[string]json.RawMessage
	Enabled_ map[string]bool
	External map[string]bool
}

func NewGroups(profiles map[string]json.RawMessage, enabled map[string]bool, external ...map[string]bool) *FakeGroups {
	f := &FakeGroups{Profiles: profiles, Enabled_: enabled, External: map[string]bool{}}
	if len(external) > 0 && external[0] != nil {
		f.External = external[0]
	}
	return f
}

func (f *FakeGroups) Enabled(name string) (bool, error) {
	ok, exists := f.Enabled_[name]
	if !exists {
		return false, errors.New("组不存在")
	}
	return ok, nil
}

func (f *FakeGroups) AuthProfile(name string) (json.RawMessage, error) {
	p, ok := f.Profiles[name]
	if !ok {
		return nil, errors.New("组不存在")
	}
	return p, nil
}

func (f *FakeGroups) SSOUseDefaultBrowser(name, ssoType string) (bool, error) {
	return f.External[name+ssoType], nil
}

func (f *FakeGroups) GetGroupNames() []string {
	names := make([]string, 0, len(f.Profiles))
	for name := range f.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (f *FakeGroups) ByName(name string) (*auth.GroupInfo, error) {
	p, ok := f.Profiles[name]
	if !ok {
		return nil, errors.New("组不存在")
	}
	return &auth.GroupInfo{Name: name, AuthProfile: p}, nil
}

func (f *FakeGroups) HasAuthType(authProfile json.RawMessage, authType string) bool {
	var profile struct {
		Step []struct{ Type string } `json:"step"`
	}
	if err := json.Unmarshal(authProfile, &profile); err == nil {
		for _, step := range profile.Step {
			if step.Type == authType {
				return true
			}
		}
	}
	return false
}

// FakeProviders 是 auth.Providers 的内存实现（仅供测试）
type FakeProviders struct {
	Config_ map[string]map[string]any
}

func NewProviders(cfg map[string]map[string]any) *FakeProviders {
	return &FakeProviders{Config_: cfg}
}

func (f *FakeProviders) Config(name, typ string) (map[string]any, error) {
	cfg, ok := f.Config_[name]
	if !ok {
		return nil, errors.New("Provider 不存在")
	}
	return cfg, nil
}

func (f *FakeProviders) ssoConfig(name string) (map[string]any, error) {
	cfg, ok := f.Config_[name]
	if !ok {
		return nil, errors.New("Provider 不存在")
	}
	return cfg, nil
}

func decodeConfig[T any](cfg map[string]any) (*T, error) {
	b, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

func (f *FakeProviders) WXWorkConfig(name string) (*auth.WXWorkConfig, error) {
	cfg, err := f.ssoConfig(name)
	if err != nil {
		return nil, err
	}
	return decodeConfig[auth.WXWorkConfig](cfg)
}

func (f *FakeProviders) FeishuConfig(name string) (*auth.FeishuConfig, error) {
	cfg, err := f.ssoConfig(name)
	if err != nil {
		return nil, err
	}
	return decodeConfig[auth.FeishuConfig](cfg)
}

func (f *FakeProviders) DingtalkConfig(name string) (*auth.DingtalkConfig, error) {
	cfg, err := f.ssoConfig(name)
	if err != nil {
		return nil, err
	}
	return decodeConfig[auth.DingtalkConfig](cfg)
}

// FakeCertificates 是 auth.Certificates 的内存实现（仅供测试）
type FakeCertificates struct {
	Trusted_ map[string]bool
}

func NewCertificates(trusted map[string]bool) *FakeCertificates {
	return &FakeCertificates{Trusted_: trusted}
}

func (f *FakeCertificates) Trusted(cert *x509.Certificate, deviceID string) bool {
	if cert == nil {
		return false
	}
	return f.Trusted_[cert.Subject.CommonName+":"+deviceID]
}
