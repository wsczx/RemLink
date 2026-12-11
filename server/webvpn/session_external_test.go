package webvpn

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wsczx/remlink/dbdata"
)

func TestExternalUserRequiresDBProjection(t *testing.T) {
	setupDB(t)
	defer dbdata.Stop()

	policy := &dbdata.Policy{Name: "external-projection", Status: 1, TrafficQuota: 0, ClientDns: []dbdata.ValData{{Val: "1.1.1.1"}}}
	require.NoError(t, dbdata.Policies.SetPolicy(policy))
	group := &dbdata.Group{Name: "external-projection", Status: 1, PolicyId: policy.Id}
	require.NoError(t, dbdata.Groups.SetGroup(group))

	claims := map[string]any{
		"webvpn_grant_type": "dingtalk",
		"webvpn_groups":     []string{group.Name},
	}

	assert.Nil(t, testManager.Users().Resolve("not-projected", claims), "claims 不能替代 DB 用户事实")

	user := &dbdata.User{Username: "projected", Type: "dingtalk", Status: 1, Groups: []string{group.Name}}
	require.NoError(t, dbdata.Users.SetUser(user))
	resolved := testManager.Users().Resolve("projected", claims)
	require.NotNil(t, resolved)
	assert.Equal(t, "dingtalk", resolved.Type)
	assert.Equal(t, []string{group.Name}, resolved.Groups)
}
