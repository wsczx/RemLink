package auth_test

import (
	"encoding/json"
	"testing"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/dbtest"
)

// 内存 fake 实现 auth.Sources 契约，与 dbdata 过渡适配器共用同一套断言
func TestAuthSourcesContract(t *testing.T) {
	profile, _ := json.Marshal(auth.GroupAuthProfile{Step: []auth.AuthMethodConfig{{Type: "wxwork", Provider: "contract-sso"}}})

	dbtest.Suite(t, dbtest.Fixture{
		Sources: auth.Sources{
			Users: dbtest.NewUsers(auth.LoginUser{
				Username: "contract-user",
				Status:   1,
				Groups:   []string{"contract-group"},
				Nickname: "u",
			}),
			Groups: dbtest.NewGroups(map[string]json.RawMessage{
				"contract-group":    profile,
				"contract-disabled": profile,
			}, map[string]bool{
				"contract-group":    true,
				"contract-disabled": false,
			}, map[string]bool{"contract-groupwxwork": true}),
			Providers: dbtest.NewProviders(map[string]map[string]any{
				"contract-sso": {"corp_id": "c", "agent_id": "a", "secret": "s", "use_default_browser": true},
			}),
			Certificates: dbtest.NewCertificates(map[string]bool{}),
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
