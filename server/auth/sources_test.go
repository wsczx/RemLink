package auth

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"slices"
	"sort"

	"github.com/wsczx/remlink/pkg/utils"
)

// 内存用户查询
type fakeUsers struct {
	users map[string]LoginUser
}

func (f *fakeUsers) Get(name string) (LoginUser, error) {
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

func (f *fakeUsers) UserNamesInGroups(groupNames []string) ([]string, error) {
	names := make([]string, 0, len(f.users))
	for name, u := range f.users {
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

func (f *fakeGroups) GetGroupNames() []string {
	names := make([]string, 0, len(f.profiles))
	for name := range f.profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (f *fakeGroups) ByName(name string) (*GroupInfo, error) {
	p, ok := f.profiles[name]
	if !ok {
		return nil, errors.New("组不存在")
	}
	return &GroupInfo{Name: name, AuthProfile: p}, nil
}

func (f *fakeGroups) HasAuthType(authProfile json.RawMessage, authType string) bool {
	for _, step := range parseSteps(authProfile) {
		if step.Type == authType {
			return true
		}
	}
	return false
}

func parseSteps(raw json.RawMessage) []struct{ Type string } {
	var profile struct {
		Step []struct{ Type string } `json:"step"`
	}
	if err := json.Unmarshal(raw, &profile); err == nil && len(profile.Step) > 0 {
		return profile.Step
	}
	var steps []struct{ Type string }
	if err := json.Unmarshal(raw, &steps); err != nil {
		return nil
	}
	return steps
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

func (f *fakeProviders) WXWorkConfig(name string) (*WXWorkConfig, error)     { return nil, nil }
func (f *fakeProviders) FeishuConfig(name string) (*FeishuConfig, error)     { return nil, nil }
func (f *fakeProviders) DingtalkConfig(name string) (*DingtalkConfig, error) { return nil, nil }

// 内存证书信任查询
type fakeCertificates struct {
	trusted map[string]bool // key = subject common name + deviceID
}

func (f *fakeCertificates) Trusted(cert *x509.Certificate, deviceID string) bool {
	return f.trusted[cert.Subject.CommonName+":"+deviceID]
}

func buildSources(users *fakeUsers, groups *fakeGroups, providers *fakeProviders, certs *fakeCertificates) *Sources {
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
	return &Sources{Users: users, Groups: groups, Providers: providers, Certificates: certs}
}
