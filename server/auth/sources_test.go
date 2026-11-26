package auth

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/pkg/utils"
)

// fakeUsers 是 auth.Users 的测试实现（memory，不碰 DB）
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

// fakeGroups 是 auth.Groups 的测试实现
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

// fakeProviders 是 auth.Providers 的测试实现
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

// fakeCertificates 是 auth.Certificates 的测试实现
type fakeCertificates struct {
	trusted map[string]bool // key = subject common name + deviceID
}

func (f *fakeCertificates) Trusted(cert *x509.Certificate, deviceID string) bool {
	return f.trusted[cert.Subject.CommonName+":"+deviceID]
}

func TestContractUsers_Get(t *testing.T) {
	f := &fakeUsers{users: map[string]LoginUser{
		"alice": {Status: 1, Nickname: "Alice", Groups: []string{"g1"}},
	}}
	u, err := f.Get("alice")
	assert.Nil(t, err)
	assert.Equal(t, "Alice", u.Nickname)
	assert.Equal(t, []string{"g1"}, u.Groups)

	_, err = f.Get("bob")
	assert.NotNil(t, err)
}

func TestContractGroups_AuthProfile(t *testing.T) {
	f := &fakeGroups{profiles: map[string]json.RawMessage{
		"g1": json.RawMessage(`{"step":[{"type":"local"}]}`),
	}}
	p, err := f.AuthProfile("g1")
	assert.Nil(t, err)
	assert.JSONEq(t, `{"step":[{"type":"local"}]}`, string(p))

	_, err = f.AuthProfile("g9")
	assert.NotNil(t, err)
}

func TestContractProviders_Config(t *testing.T) {
	f := &fakeProviders{cfg: map[string]map[string]any{
		"ldap-beijing": {"addr": "10.0.0.1:389"},
	}}
	c, err := f.Config("ldap-beijing", "ldap")
	assert.Nil(t, err)
	assert.Equal(t, "10.0.0.1:389", c["addr"])

	_, err = f.Config("nope", "ldap")
	assert.NotNil(t, err)
}

func TestContractCertificates_Trusted(t *testing.T) {
	f := &fakeCertificates{trusted: map[string]bool{"cn:dev1": true}}
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "cn"}}
	assert.True(t, f.Trusted(cert, "dev1"))
	assert.False(t, f.Trusted(cert, "dev2"))
	assert.False(t, f.Trusted(&x509.Certificate{Subject: pkix.Name{CommonName: "other"}}, "dev1"))
}
