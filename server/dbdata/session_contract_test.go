package dbdata_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/dbtest"
	"github.com/wsczx/remlink/session"
)

// 验证存储模型投影到会话 ConnSettings 时关键字段不丢失
func TestSessionSourcesContract(t *testing.T) {
	dbtest.SetupDB(t)

	p := &dbdata.Policy{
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
	}
	require.NoError(t, dbdata.Policies.SetPolicy(p))

	g := &dbdata.Group{
		Name: "session-contract-group", Status: 1, PolicyId: p.Id,
		OutDev:     "lo",
		ClientCidr: "10.9.0.0/24", ClientStart: "10.9.0.10", ClientEnd: "10.9.0.20", ClientGateway: "10.9.0.1",
		SplitDns: []dbdata.ValData{{Val: "split.example"}},
	}
	require.NoError(t, dbdata.Groups.SetGroup(g))

	u := &dbdata.User{
		Username: "session-contract-user", Nickname: "合同用户", Mtu: 1400,
		TrafficUsed: 77, Groups: []string{g.Name}, Status: 1,
	}
	require.NoError(t, dbdata.Users.SetUser(u))

	stores := dbtest.NewStores(t)
	su, err := dbdata.NewSessionSources(stores).Users.(*dbdata.SessionUsers).Get(u.Username)
	require.NoError(t, err)
	assert.Equal(t, u.Nickname, su.Nickname)
	assert.Equal(t, u.Mtu, su.Mtu)
	assert.Equal(t, u.TrafficUsed, su.TrafficUsed)

	sg, err := dbdata.NewSessionSources(stores).Groups.(*dbdata.SessionGroups).Get(g.Name)
	require.NoError(t, err)
	assert.Equal(t, g.Id, sg.Id)
	assert.Equal(t, g.Name, sg.Name)
	assert.Equal(t, g.PolicyId, sg.PolicyId)
	assert.Equal(t, g.ClientCidr, sg.ClientCidr)
	assert.Equal(t, g.OutDev, sg.OutDev)
	require.Len(t, sg.SplitDns, 1)
	assert.Equal(t, "split.example", sg.SplitDns[0].Val)

	settings, err := dbdata.NewSessionSources(stores).Policies.(*dbdata.SessionPolicies).Get(u.Username, g.Name)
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
}

func TestSessionIPMapsSaveAddressKeepsLeaseFields(t *testing.T) {
	dbtest.SetupDB(t)
	row := &dbdata.IpMap{
		IpAddr: "192.0.2.10", IpAddr6: "2001:db8::10", MacAddr: "00:11:22:33:44:55",
		Group: "lease-contract", Username: "user-a", Status: "expired",
	}
	require.NoError(t, dbdata.IpMaps.SetIpMap(row))
	claimed, err := dbdata.IpMaps.TakeOver(row.Id, "node-a", row.MacAddr, row.Group, row.Username, time.Now().Add(time.Hour))
	require.NoError(t, err)
	require.True(t, claimed)

	before := &dbdata.IpMap{}
	require.NoError(t, dbdata.IpMaps.GetByID(row.Id, before))

	maps := dbdata.NewSessionSources(dbtest.NewStores(t)).IPMaps.(*dbdata.SessionIPMaps)
	entry := &session.IPMap{
		Id: before.Id, IpAddr: before.IpAddr, IpAddr6: before.IpAddr6,
		MacAddr: before.MacAddr, Group: before.Group, Username: "user-b",
		Status: "expired", LeaseUntil: time.Time{}, NodeID: "node-b",
	}
	require.NoError(t, maps.SaveAddress(entry))

	after := &dbdata.IpMap{}
	require.NoError(t, dbdata.IpMaps.GetByID(row.Id, after))
	assert.Equal(t, "user-b", after.Username)
	assert.Equal(t, "2001:db8::10", after.IpAddr6)
	assert.Equal(t, before.Status, after.Status)
	assert.Equal(t, before.NodeID, after.NodeID)
	assert.Equal(t, before.LeaseUntil.Unix(), after.LeaseUntil.Unix())
}
