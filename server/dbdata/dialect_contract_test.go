package dbdata_test

import (
	"encoding/json"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/dbtest"
	"github.com/wsczx/remlink/pkg/security"
	"github.com/wsczx/remlink/session"
)

func TestDialectStoreContract(t *testing.T) {
	dbtest.SetupDB(t)

	profile, err := json.Marshal(auth.GroupAuthProfile{
		Step: []auth.AuthMethodConfig{{Type: "local"}},
	})
	require.NoError(t, err)

	policy := &dbdata.Policy{
		Name: "dialect-policy", Status: 1,
		Bandwidth: 1001, BandwidthUp: 1002,
		TrafficQuota: 1003, TrafficReset: "monthly",
		ClientDns:    []dbdata.ValData{{Val: "223.5.5.5"}},
		RouteInclude: []dbdata.ValData{{Val: "10.10.0.0/16"}},
	}
	require.NoError(t, dbdata.Policies.SetPolicy(policy))

	group := &dbdata.Group{
		Name: "dialect-group", Status: 1, PolicyId: policy.Id,
		AuthProfile: profile, ClientCidr: "10.9.0.0/24",
		ClientStart: "10.9.0.10", ClientEnd: "10.9.0.20", ClientGateway: "10.9.0.1",
	}
	require.NoError(t, dbdata.Groups.SetGroup(group))

	user := &dbdata.User{
		Username: "dialect-user", Type: "local", Status: 1,
		Groups: []string{group.Name}, PinCode: "test-password",
		Nickname: "方言用户", Mtu: 1400, TrafficUsed: 77,
	}
	require.NoError(t, dbdata.Users.SetUser(user))

	provider := &dbdata.Provider{
		Name: "dialect-provider", Type: "wxwork", Status: 1,
		Config: security.EncryptedJSON[json.RawMessage]{
			Data: json.RawMessage(`{"corp_id":"c","agent_id":"a","secret":"s","use_default_browser":true}`),
		},
	}
	require.NoError(t, dbdata.Providers.Set(provider))

	ipMap := &dbdata.IpMap{
		IpAddr: "10.9.0.10", MacAddr: "02:00:00:00:00:10",
		Group: group.Name, Username: user.Username, Keep: true,
	}
	require.NoError(t, dbdata.IpMaps.SetIpMap(ipMap))

	var gotUser dbdata.User
	require.NoError(t, dbdata.Users.GetByUsername(user.Username, &gotUser))
	assert.Equal(t, user.Nickname, gotUser.Nickname)
	assert.Equal(t, user.Mtu, gotUser.Mtu)
	assert.Equal(t, user.TrafficUsed, gotUser.TrafficUsed)
	assert.Equal(t, []string{group.Name}, gotUser.Groups)

	var gotGroup dbdata.Group
	require.NoError(t, dbdata.Groups.GetByName(group.Name, &gotGroup))
	assert.Equal(t, group.ClientCidr, gotGroup.ClientCidr)
	assert.JSONEq(t, string(profile), string(gotGroup.AuthProfile))

	var gotPolicy dbdata.Policy
	require.NoError(t, dbdata.Policies.ByName(policy.Name, &gotPolicy))
	assert.Equal(t, policy.Bandwidth, gotPolicy.Bandwidth)
	assert.Equal(t, policy.TrafficReset, gotPolicy.TrafficReset)
	require.Len(t, gotPolicy.ClientDns, 1)
	assert.Equal(t, "223.5.5.5", gotPolicy.ClientDns[0].Val)

	var gotIP dbdata.IpMap
	require.NoError(t, dbdata.IpMaps.GetByIP(ipMap.IpAddr, &gotIP))
	assert.Equal(t, user.Username, gotIP.Username)
	assert.Equal(t, group.Name, gotIP.Group)

	stores := dbdata.NewStores(dbtest.DB())
	defer stores.Release()
	sources := dbdata.NewSessionSources(stores)
	su, err := sources.Users.Get(user.Username)
	require.NoError(t, err)
	assert.Equal(t, user.Nickname, su.Nickname)
	assert.Equal(t, user.TrafficUsed, su.TrafficUsed)

	sg, err := sources.Groups.Get(group.Name)
	require.NoError(t, err)
	assert.Equal(t, group.ClientCidr, sg.ClientCidr)

	sp, err := sources.Policies.Get(user.Username, group.Name)
	require.NoError(t, err)
	assert.NotNil(t, sp)
	assert.Equal(t, policy.Bandwidth, sp.Bandwidth)
	assert.Equal(t, "10.10.0.0/16", sp.RouteInclude[0].Val)

	sip := &session.IPMap{}
	require.NoError(t, sources.IPMaps.ByIP(ipMap.IpAddr, sip))
	assert.Equal(t, user.Username, sip.Username)
	assert.True(t, net.ParseIP(ipMap.IpAddr).Equal(net.ParseIP(sip.IpAddr)))
}
