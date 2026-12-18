package dbdata_test

import (
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/dbtest"
	"github.com/wsczx/remlink/pkg/security"
	"github.com/wsczx/remlink/session"
)

// 真实存储适配器实现 auth.Data
func TestAuthDataContract(t *testing.T) {
	dbtest.SetupDB(t)

	pt := &dbdata.Policy{PolicyRules: session.PolicyRules{Name: "contract-policy", Status: 1, ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}}}}
	if err := dbtest.DB(t).Policies.SetPolicy(pt); err != nil {
		t.Fatalf("SetPolicy: %v", err)
	}
	profile, _ := json.Marshal(auth.GroupAuthProfile{Step: []auth.AuthMethodConfig{{Type: "wxwork", Provider: "contract-sso"}}})
	if err := dbtest.DB(t).Groups.SetGroup(&dbdata.Group{
		Name: "contract-group", Status: 1, PolicyId: pt.Id, AuthProfile: profile,
	}); err != nil {
		t.Fatalf("SetGroup: %v", err)
	}
	if err := dbtest.DB(t).Groups.SetGroup(&dbdata.Group{
		Name: "contract-disabled", Status: 2, PolicyId: pt.Id, AuthProfile: profile,
	}); err != nil {
		t.Fatalf("SetGroup: %v", err)
	}
	if err := dbtest.DB(t).Users.SetUser(&dbdata.User{
		Username: "contract-user", Groups: []string{"contract-group"}, Status: 1,
	}); err != nil {
		t.Fatalf("SetUser: %v", err)
	}
	if err := dbtest.DB(t).Providers.Set(&dbdata.Provider{
		Name: "contract-sso", Type: "wxwork", Status: 1,
		Config: security.EncryptedJSON[json.RawMessage]{Data: json.RawMessage(`{"corp_id":"c","agent_id":"a","secret":"s","use_default_browser":true}`)},
	}); err != nil {
		t.Fatalf("SetProvider: %v", err)
	}

	db := dbtest.DB(t)
	dbtest.Suite(t, dbtest.Fixture{
		Data:          *dbdata.NewAuthData(db),
		User:          "contract-user",
		MissingUser:   "contract-missing-user",
		Group:         "contract-group",
		DisabledGroup: "contract-disabled",
		MissingGroup:  "contract-missing-group",
		Profile:       string(profile),
		ProviderName:  "contract-sso",
	})
}

func TestDialectStoreContract(t *testing.T) {
	dbtest.SetupDB(t)

	profile, err := json.Marshal(auth.GroupAuthProfile{
		Step: []auth.AuthMethodConfig{{Type: "local"}},
	})
	require.NoError(t, err)

	policy := &dbdata.Policy{PolicyRules: session.PolicyRules{
		Name: "dialect-policy", Status: 1,
		Bandwidth: 1001, BandwidthUp: 1002,
		TrafficQuota: 1003, TrafficReset: "monthly",
		ClientDns:    []dbdata.ValData{{Val: "223.5.5.5"}},
		RouteInclude: []dbdata.ValData{{Val: "10.10.0.0/16"}},
	}}
	require.NoError(t, dbtest.DB(t).Policies.SetPolicy(policy))

	group := &dbdata.Group{
		Name: "dialect-group", Status: 1, PolicyId: policy.Id,
		AuthProfile: profile, ClientCidr: "10.9.0.0/24",
		ClientStart: "10.9.0.10", ClientEnd: "10.9.0.20", ClientGateway: "10.9.0.1",
	}
	require.NoError(t, dbtest.DB(t).Groups.SetGroup(group))

	user := &dbdata.User{
		Username: "dialect-user", Type: "local", Status: 1,
		Groups: []string{group.Name}, PinCode: "test-password",
		Nickname: "方言用户", Mtu: 1400, TrafficUsed: 77,
	}
	require.NoError(t, dbtest.DB(t).Users.SetUser(user))

	provider := &dbdata.Provider{
		Name: "dialect-provider", Type: "wxwork", Status: 1,
		Config: security.EncryptedJSON[json.RawMessage]{
			Data: json.RawMessage(`{"corp_id":"c","agent_id":"a","secret":"s","use_default_browser":true}`),
		},
	}
	require.NoError(t, dbtest.DB(t).Providers.Set(provider))

	ipMap := &dbdata.IpMap{
		IpAddr: "10.9.0.10", MacAddr: "02:00:00:00:00:10",
		Group: group.Name, Username: user.Username, Keep: true,
	}
	require.NoError(t, dbtest.DB(t).IpMaps.SetIpMap(ipMap))

	var gotUser dbdata.User
	require.NoError(t, dbtest.DB(t).Users.GetByUsername(user.Username, &gotUser))
	assert.Equal(t, user.Nickname, gotUser.Nickname)
	assert.Equal(t, user.Mtu, gotUser.Mtu)
	assert.Equal(t, user.TrafficUsed, gotUser.TrafficUsed)
	assert.Equal(t, []string{group.Name}, gotUser.Groups)

	var gotGroup dbdata.Group
	require.NoError(t, dbtest.DB(t).Groups.GetByName(group.Name, &gotGroup))
	assert.Equal(t, group.ClientCidr, gotGroup.ClientCidr)
	assert.JSONEq(t, string(profile), string(gotGroup.AuthProfile))

	var gotPolicy dbdata.Policy
	require.NoError(t, dbtest.DB(t).Policies.ByName(policy.Name, &gotPolicy))
	assert.Equal(t, policy.Bandwidth, gotPolicy.Bandwidth)
	assert.Equal(t, policy.TrafficReset, gotPolicy.TrafficReset)
	require.Len(t, gotPolicy.ClientDns, 1)
	assert.Equal(t, "223.5.5.5", gotPolicy.ClientDns[0].Val)

	var gotIP dbdata.IpMap
	require.NoError(t, dbtest.DB(t).IpMaps.GetByIP(ipMap.IpAddr, &gotIP))
	assert.Equal(t, user.Username, gotIP.Username)
	assert.Equal(t, group.Name, gotIP.Group)

	db := dbtest.DB(t)
	data := dbdata.NewSessionData(db)
	su, err := data.Users.SessionUser(user.Username)
	require.NoError(t, err)
	assert.Equal(t, user.Nickname, su.Nickname)
	assert.Equal(t, user.TrafficUsed, su.TrafficUsed)

	sg, err := data.Groups.SessionGroup(group.Name)
	require.NoError(t, err)
	assert.Equal(t, group.ClientCidr, sg.ClientCidr)

	sp, err := data.Policies.SessionPolicy(user.Username, group.Name)
	require.NoError(t, err)
	assert.NotNil(t, sp)
	assert.Equal(t, policy.Bandwidth, sp.Bandwidth)
	assert.Equal(t, "10.10.0.0/16", sp.RouteInclude[0].Val)

	sip := &session.IPMap{}
	require.NoError(t, data.IPMaps.ByIP(ipMap.IpAddr, sip))
	assert.Equal(t, user.Username, sip.Username)
	assert.True(t, net.ParseIP(ipMap.IpAddr).Equal(net.ParseIP(sip.IpAddr)))
}

// 验证存储模型投影到会话 ConnSettings 时关键字段不丢失
func TestSessionDataContract(t *testing.T) {
	dbtest.SetupDB(t)

	p := &dbdata.Policy{PolicyRules: session.PolicyRules{
		Name: "session-contract-policy", Status: 1,
		AllowLan: true, Bandwidth: 1001, BandwidthUp: 1002,
		TrafficQuota: 1003, TrafficReset: "monthly",
		DsIncludeDomains: "included.example",
		ClientDns:        []dbdata.ValData{{Val: "223.5.5.5"}},
		RouteInclude:     []dbdata.ValData{{Val: "10.10.0.0/16"}},
		RouteExclude:     []dbdata.ValData{{Val: "10.10.1.0/24"}},
		LinkAcl: []dbdata.GroupLinkAcl{{
			Action: "allow", Protocol: dbdata.TCP, Val: "0.0.0.0/0", Port: "80,443",
		}},
		EnableFakeDNS:   true,
		FakeDNSUpstream: "223.6.6.6",
		FakeDNSInclude:  "included.example",
		PreferIPv6:      true,
		DomainDeny:      "ads.example,tracker.example",
		DomainAllow:     "www.ads.example",
	}}
	require.NoError(t, dbtest.DB(t).Policies.SetPolicy(p))

	g := &dbdata.Group{
		Name: "session-contract-group", Status: 1, PolicyId: p.Id,
		OutDev:     "lo",
		ClientCidr: "10.9.0.0/24", ClientStart: "10.9.0.10", ClientEnd: "10.9.0.20", ClientGateway: "10.9.0.1",
		SplitDns: []dbdata.ValData{{Val: "split.example"}},
	}
	require.NoError(t, dbtest.DB(t).Groups.SetGroup(g))

	u := &dbdata.User{
		Username: "session-contract-user", Nickname: "合同用户", Mtu: 1400,
		TrafficUsed: 77, Groups: []string{g.Name}, Status: 1,
	}
	require.NoError(t, dbtest.DB(t).Users.SetUser(u))

	db := dbtest.DB(t)
	su, err := dbdata.NewSessionData(db).Users.SessionUser(u.Username)
	require.NoError(t, err)
	assert.Equal(t, u.Nickname, su.Nickname)
	assert.Equal(t, u.Mtu, su.Mtu)
	assert.Equal(t, u.TrafficUsed, su.TrafficUsed)

	sg, err := dbdata.NewSessionData(db).Groups.SessionGroup(g.Name)
	require.NoError(t, err)
	assert.Equal(t, g.Id, sg.Id)
	assert.Equal(t, g.Name, sg.Name)
	assert.Equal(t, g.PolicyId, sg.PolicyId)
	assert.Equal(t, g.ClientCidr, sg.ClientCidr)
	assert.Equal(t, g.OutDev, sg.OutDev)
	require.Len(t, sg.SplitDns, 1)
	assert.Equal(t, "split.example", sg.SplitDns[0].Val)

	settings, err := dbdata.NewSessionData(db).Policies.SessionPolicy(u.Username, g.Name)
	require.NoError(t, err)
	require.NotNil(t, settings)

	assert.Equal(t, g.Id, settings.GroupId)
	assert.Equal(t, g.Name, settings.GroupName)
	assert.Equal(t, g.OutDev, settings.OutDev)
	assert.True(t, settings.AllowLan)
	assert.Equal(t, p.Bandwidth, settings.Bandwidth)
	assert.Equal(t, p.BandwidthUp, settings.BandwidthUp)
	assert.Equal(t, p.TrafficQuota, settings.TrafficQuota)
	assert.Equal(t, p.TrafficReset, settings.TrafficReset)
	assert.Equal(t, p.DsExcludeDomains, settings.DsExcludeDomains)
	assert.Equal(t, p.DsIncludeDomains, settings.DsIncludeDomains)
	assert.True(t, settings.EnableFakeDNS)
	assert.True(t, settings.PreferIPv6)
	assert.Equal(t, p.FakeDNSUpstream, settings.FakeDNSUpstream)
	assert.Contains(t, settings.FakeDNSIncludeSet, "included.example")
	assert.Contains(t, settings.DomainDenySet, "ads.example")
	assert.Contains(t, settings.DomainDenySet, "tracker.example")
	assert.Contains(t, settings.DomainAllowSet, "www.ads.example")
	require.Len(t, settings.RouteInclude, 1)
	assert.Equal(t, "10.10.0.0/16", settings.RouteInclude[0].Val)
	require.Len(t, settings.RouteExclude, 1)
	assert.Equal(t, "10.10.1.0/24", settings.RouteExclude[0].Val)
	require.Len(t, settings.SplitDns, 1)
	assert.Equal(t, "split.example", settings.SplitDns[0].Val)
	require.Len(t, settings.ClientDns, 1)
	assert.Equal(t, "223.5.5.5", settings.ClientDns[0].Val)
	require.Len(t, settings.LinkAcl, 1)
	assert.Equal(t, "allow", settings.LinkAcl[0].Action)
	assert.Equal(t, dbdata.TCP, settings.LinkAcl[0].Protocol)
	assert.Equal(t, "0.0.0.0/0", settings.LinkAcl[0].Val)
	assert.Equal(t, "80,443", settings.LinkAcl[0].Port)

	settings2, err := dbdata.NewSessionData(db).Policies.SessionPolicy(u.Username, g.Name)
	require.NoError(t, err)
	assert.Equal(t, settings.ComputePolicyVersion(), settings2.ComputePolicyVersion(), "同一策略连续构造版本必须稳定，否则在线连接会被反复判定过期")
}

func TestSessionIPMapDataSaveAddressKeepsLeaseFields(t *testing.T) {
	dbtest.SetupDB(t)
	row := &dbdata.IpMap{
		IpAddr: "192.0.2.10", IpAddr6: "2001:db8::10", MacAddr: "00:11:22:33:44:55",
		Group: "lease-contract", Username: "user-a", Status: "expired",
	}
	require.NoError(t, dbtest.DB(t).IpMaps.SetIpMap(row))
	claimed, err := dbtest.DB(t).IpMaps.TakeOver(row.Id, "node-a", row.MacAddr, row.Group, row.Username, time.Now().Add(time.Hour))
	require.NoError(t, err)
	require.True(t, claimed)

	before := &dbdata.IpMap{}
	require.NoError(t, dbtest.DB(t).IpMaps.GetByID(row.Id, before))

	maps := dbtest.DB(t).IpMaps
	entry := &session.IPMap{
		Id: before.Id, IpAddr: before.IpAddr, IpAddr6: before.IpAddr6,
		MacAddr: before.MacAddr, Group: before.Group, Username: "user-b",
		Status: "expired", LeaseUntil: time.Time{}, NodeID: "node-b",
	}
	require.NoError(t, maps.SaveAddress(entry))

	after := &dbdata.IpMap{}
	require.NoError(t, dbtest.DB(t).IpMaps.GetByID(row.Id, after))
	assert.Equal(t, "user-b", after.Username)
	assert.Equal(t, "2001:db8::10", after.IpAddr6)
	assert.Equal(t, before.Status, after.Status)
	assert.Equal(t, before.NodeID, after.NodeID)
	assert.Equal(t, before.LeaseUntil.Unix(), after.LeaseUntil.Unix())
}
