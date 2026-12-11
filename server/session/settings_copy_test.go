package session

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
)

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
