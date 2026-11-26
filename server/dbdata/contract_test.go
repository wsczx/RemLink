package dbdata_test

import (
	"encoding/json"
	"testing"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/dbtest"
	"github.com/wsczx/remlink/pkg/security"
)

// 过渡适配器实现 auth.Sources 契约，与内存 fake 共用同一套断言
func TestAuthSourcesContract(t *testing.T) {
	dbtest.SetupDB(t)

	pt := &dbdata.Policy{Name: "contract-policy", Status: 1, ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}}}
	if err := dbdata.Policies.SetPolicy(pt); err != nil {
		t.Fatalf("SetPolicy: %v", err)
	}
	profile, _ := json.Marshal(auth.GroupAuthProfile{Step: []auth.AuthMethodConfig{{Type: "wxwork", Provider: "contract-sso"}}})
	if err := dbdata.Groups.SetGroup(&dbdata.Group{
		Name: "contract-group", Status: 1, PolicyId: pt.Id, AuthProfile: profile,
	}); err != nil {
		t.Fatalf("SetGroup: %v", err)
	}
	if err := dbdata.Groups.SetGroup(&dbdata.Group{
		Name: "contract-disabled", Status: 2, PolicyId: pt.Id, AuthProfile: profile,
	}); err != nil {
		t.Fatalf("SetGroup: %v", err)
	}
	if err := dbdata.Users.SetUser(&dbdata.User{
		Username: "contract-user", Groups: []string{"contract-group"}, Status: 1,
	}); err != nil {
		t.Fatalf("SetUser: %v", err)
	}
	if err := dbdata.Providers.Set(&dbdata.Provider{
		Name: "contract-sso", Type: "wxwork", Status: 1,
		Config: security.EncryptedJSON[json.RawMessage]{Data: json.RawMessage(`{"corp_id":"c","agent_id":"a","secret":"s","use_default_browser":true}`)},
	}); err != nil {
		t.Fatalf("SetProvider: %v", err)
	}

	dbtest.Suite(t, dbtest.Fixture{
		Sources: auth.Sources{
			Users:        &dbdata.AuthUsersAdapter{},
			Groups:       &dbdata.AuthGroupsAdapter{},
			Providers:    &dbdata.AuthProvidersAdapter{},
			Certificates: &dbdata.AuthCertificatesAdapter{},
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
