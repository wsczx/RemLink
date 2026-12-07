package session

import (
	"crypto/x509"
	"encoding/json"

	"github.com/wsczx/remlink/auth"
)

type fakeAuthUsers struct{}

func (fakeAuthUsers) Get(name string) (auth.LoginUser, error) {
	return auth.LoginUser{Username: name, Status: 1}, nil
}
func (fakeAuthUsers) Label(_, nickname string) string { return nickname }
func (fakeAuthUsers) UserNamesInGroups([]string) ([]string, error) {
	return nil, nil
}

type fakeAuthGroups struct{}

func (fakeAuthGroups) Enabled(string) (bool, error) { return true, nil }
func (fakeAuthGroups) AuthProfile(string) (json.RawMessage, error) {
	return json.RawMessage(`{"step":[{"type":"local"}]}`), nil
}
func (fakeAuthGroups) SSOUseDefaultBrowser(string, string) (bool, error) { return false, nil }
func (fakeAuthGroups) GetGroupNames() []string                           { return nil }
func (fakeAuthGroups) ByName(name string) (*auth.GroupInfo, error) {
	return &auth.GroupInfo{Name: name}, nil
}
func (fakeAuthGroups) HasAuthType(json.RawMessage, string) bool { return false }

type fakeAuthProviders struct{}

func (fakeAuthProviders) Config(string, string) (map[string]any, error) { return nil, nil }
func (fakeAuthProviders) WXWorkConfig(string) (*auth.WXWorkConfig, error) {
	return &auth.WXWorkConfig{}, nil
}
func (fakeAuthProviders) FeishuConfig(string) (*auth.FeishuConfig, error) {
	return &auth.FeishuConfig{}, nil
}
func (fakeAuthProviders) DingtalkConfig(string) (*auth.DingtalkConfig, error) {
	return &auth.DingtalkConfig{}, nil
}

type fakeAuthCertificates struct{}

func (fakeAuthCertificates) Trusted(*x509.Certificate, string) bool { return false }
