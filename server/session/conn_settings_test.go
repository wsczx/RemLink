package session

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestConnSettingsComputePolicyVersion(t *testing.T) {
	ast := assert.New(t)
	settings := &ConnSettings{
		Username:  "user",
		GroupId:   1,
		GroupName: "group",
		OutDev:    "eth0",
		AllowLan:  true,
		RouteInclude: []RouteEntry{
			{Val: "10.0.0.0/8", IpMask: "255.0.0.0"},
		},
		ClientDns:         []RouteEntry{{Val: "1.1.1.1", IpMask: "255.255.255.255"}},
		Bandwidth:         100,
		BandwidthUp:       50,
		TrafficQuota:      1024,
		TrafficReset:      "daily",
		TrafficPeriod:     "20261214000000",
		EnableFakeDNS:     true,
		FakeDNSUpstream:   "1.1.1.1",
		FakeDNSIncludeSet: map[string]struct{}{"example.com": {}},
		FakeDNSExcludeSet: map[string]struct{}{"test.com": {}},
		PreferIPv6:        true,
	}

	first := settings.ComputePolicyVersion()
	ast.NotEmpty(first)
	ast.Equal(first, settings.ComputePolicyVersion())

	settings.PolicyVersion = "from-old-db"
	settings.TrafficPeriod = "20261215000000"
	settings.Username = "other-user"
	settings.GroupId = 2
	settings.GroupName = "other-group"
	ast.Equal(first, settings.ComputePolicyVersion(), "身份和计费字段不应影响策略版本")

	settings.Username = "user"
	settings.GroupId = 1
	settings.GroupName = "group"
	settings.TrafficPeriod = "20261214000000"
	settings.PolicyVersion = ""

	settings.Bandwidth = 200
	ast.NotEqual(first, settings.ComputePolicyVersion())
	settings.Bandwidth = 100

	settings.RouteInclude = append(settings.RouteInclude, RouteEntry{Val: "192.168.0.0/16"})
	ast.NotEqual(first, settings.ComputePolicyVersion())
}

func TestCopyConnSettingsDeepCopy(t *testing.T) {
	_, ipNet, _ := net.ParseCIDR("10.0.0.0/8")
	raw := &ConnSettings{
		ClientDns:         []RouteEntry{{Val: "8.8.8.8"}},
		FakeDNSIncludeSet: map[string]struct{}{"example.com": {}},
		LinkAcl: []AclRule{{
			Action: "allow", IpNet: ipNet,
			Ports: map[uint16]int8{443: 1},
		}},
	}
	s := CopyConnSettings(raw)
	s.ClientDns[0].Val = "1.1.1.1"
	s.LinkAcl[0].Ports[443] = 0
	s.LinkAcl[0].IpNet.IP[0] = 9
	s.FakeDNSIncludeSet["evil.com"] = struct{}{}

	assert.Equal(t, "8.8.8.8", raw.ClientDns[0].Val)
	assert.Equal(t, int8(1), raw.LinkAcl[0].Ports[443])
	assert.Equal(t, byte(10), raw.LinkAcl[0].IpNet.IP[0])
	_, polluted := raw.FakeDNSIncludeSet["evil.com"]
	assert.False(t, polluted)
}
