package auth_test

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"testing"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/dbtest"
)

type contractUsers map[string]auth.LoginUser

func (f contractUsers) Get(name string) (auth.LoginUser, error) {
	u, ok := f[name]
	if !ok {
		return auth.LoginUser{}, errors.New("用户不存在")
	}
	return u, nil
}

func (f contractUsers) Label(username, nickname string) string {
	if nickname != "" {
		return username + "(" + nickname + ")"
	}
	return username
}

func (f contractUsers) UserNamesInGroups([]string) ([]string, error) { return nil, nil }

type contractGroups struct {
	profiles map[string]json.RawMessage
	enabled  map[string]bool
	external map[string]bool
}

func (f contractGroups) Enabled(name string) (bool, error) {
	ok, exists := f.enabled[name]
	if !exists {
		return false, errors.New("组不存在")
	}
	return ok, nil
}

func (f contractGroups) AuthProfile(name string) (json.RawMessage, error) {
	profile, ok := f.profiles[name]
	if !ok {
		return nil, errors.New("组不存在")
	}
	return profile, nil
}

func (f contractGroups) SSOUseDefaultBrowser(name, ssoType string) (bool, error) {
	return f.external[name+ssoType], nil
}

func (f contractGroups) GetGroupNames() []string { return nil }

func (f contractGroups) ByName(name string) (*auth.GroupInfo, error) {
	profile, ok := f.profiles[name]
	if !ok {
		return nil, errors.New("组不存在")
	}
	return &auth.GroupInfo{Name: name, AuthProfile: profile}, nil
}

func (f contractGroups) HasAuthType(profile json.RawMessage, authType string) bool {
	var v struct {
		Step []struct{ Type string } `json:"step"`
	}
	if err := json.Unmarshal(profile, &v); err != nil {
		return false
	}
	for _, step := range v.Step {
		if step.Type == authType {
			return true
		}
	}
	return false
}

type contractProviders map[string]map[string]any

func (f contractProviders) Config(name, _ string) (map[string]any, error) {
	cfg, ok := f[name]
	if !ok {
		return nil, errors.New("Provider 不存在")
	}
	return cfg, nil
}

func (f contractProviders) WXWorkConfig(string) (*auth.WXWorkConfig, error) { return nil, nil }
func (f contractProviders) FeishuConfig(string) (*auth.FeishuConfig, error) { return nil, nil }
func (f contractProviders) DingtalkConfig(string) (*auth.DingtalkConfig, error) {
	return nil, nil
}

type contractCertificates struct{}

func (contractCertificates) Trusted(*x509.Certificate, string) bool { return false }

// 内存 fake 实现 auth.Sources 契约，与 dbdata 实现共用同一套断言
func TestAuthSourcesContract(t *testing.T) {
	profile, _ := json.Marshal(auth.GroupAuthProfile{Step: []auth.AuthMethodConfig{{Type: "wxwork", Provider: "contract-sso"}}})

	dbtest.Suite(t, dbtest.Fixture{
		Sources: auth.Sources{
			Users: contractUsers{
				"contract-user": {
					Username: "contract-user",
					Status:   1,
					Groups:   []string{"contract-group"},
					Nickname: "u",
				},
			},
			Groups: contractGroups{
				profiles: map[string]json.RawMessage{
					"contract-group":    profile,
					"contract-disabled": profile,
				},
				enabled: map[string]bool{
					"contract-group":    true,
					"contract-disabled": false,
				},
				external: map[string]bool{"contract-groupwxwork": true},
			},
			Providers: contractProviders{
				"contract-sso": {"corp_id": "c", "agent_id": "a", "secret": "s", "use_default_browser": true},
			},
			Certificates: contractCertificates{},
		},
		User:          "contract-user",
		MissingUser:   "contract-missing-user",
		Group:         "contract-group",
		DisabledGroup: "contract-disabled",
		MissingGroup:  "contract-missing-group",
		Profile:       string(profile),
		ProviderName:  "contract-sso",
	})
}
