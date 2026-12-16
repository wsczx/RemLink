package session

import (
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/utils"
)

func benchV4Packet() []byte {
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 40)
	pkt[9] = 6
	copy(pkt[12:16], net.ParseIP("10.0.0.2").To4())
	copy(pkt[16:20], net.ParseIP("10.0.0.3").To4())
	return pkt
}

func benchV6Packet() []byte {
	pkt := make([]byte, 60)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], 20)
	pkt[6] = 6
	copy(pkt[8:24], net.ParseIP("2001:db8::2").To16())
	copy(pkt[24:40], net.ParseIP("2001:db8::1").To16())
	binary.BigEndian.PutUint16(pkt[40:42], 12345)
	binary.BigEndian.PutUint16(pkt[42:44], 443)
	return pkt
}

func BenchmarkCheckLinkAcl(b *testing.B) {
	_, v6net, _ := net.ParseCIDR("2001:db8::/32")
	policy := &ConnSettings{LinkAcl: []AclRule{{
		Action: aclAllow, Protocol: "tcp", IpProto: 6,
		Val: "2001:db8::/32", IpNet: v6net,
	}}}
	pl := &Payload{LType: LTypeIPData, PType: 0x00, Data: benchV6Packet()}
	c := &ConnSession{ConnSettings: CopyConnSettings(policy)}
	for b.Loop() {
		c.CheckLinkAcl(pl)
	}
}

func BenchmarkCheckLinkAclScale(b *testing.B) {
	_, allowNet, _ := net.ParseCIDR("10.0.0.3/32")
	for _, size := range []int{1, 10, 100, 1000} {
		b.Run(fmt.Sprintf("rules_%d", size), func(b *testing.B) {
			rules := make([]AclRule, 0, size)
			for i := 0; i < size-1; i++ {
				cidr := fmt.Sprintf("100.64.%d.%d/32", i/256, i%256)
				_, ipNet, err := net.ParseCIDR(cidr)
				if err != nil {
					b.Fatal(err)
				}
				rules = append(rules, AclRule{
					Action: "deny", Protocol: aclAll, Val: cidr, IpNet: ipNet,
				})
			}
			rules = append(rules, AclRule{
				Action: aclAllow, Protocol: aclAll, Val: "10.0.0.3/32", IpNet: allowNet,
			})

			pl := &Payload{LType: LTypeIPData, PType: 0x00, Data: benchV4Packet()}
			c := &ConnSession{ConnSettings: CopyConnSettings(&ConnSettings{LinkAcl: rules})}
			for b.Loop() {
				c.CheckLinkAcl(pl)
			}
		})
	}
}

type benchIPMap struct {
	rows map[string]IPMap
	byID map[int]string
	next int
}

func newBenchIPMap() *benchIPMap {
	return &benchIPMap{rows: map[string]IPMap{}, byID: map[int]string{}}
}

func (m *benchIPMap) put(row IPMap) {
	m.next++
	row.Id = m.next
	m.rows[row.IpAddr] = row
	m.byID[row.Id] = row.IpAddr
}

func (m *benchIPMap) remove(ip string) {
	if row, ok := m.rows[ip]; ok {
		delete(m.byID, row.Id)
		delete(m.rows, ip)
	}
}

func (m *benchIPMap) ByIP(ip string, dest *IPMap) error {
	row, ok := m.rows[ip]
	if !ok {
		return utils.ErrNotFound
	}
	*dest = row
	return nil
}

func (m *benchIPMap) ByMAC(string, string) (*IPMap, error) { return nil, utils.ErrNotFound }
func (m *benchIPMap) ByUser(string, string, int) ([]IPMap, error) {
	return nil, utils.ErrNotFound
}

func (m *benchIPMap) SaveAddress(row *IPMap) error {
	if row.Id == 0 {
		m.put(*row)
		*row = m.rows[row.IpAddr]
		return nil
	}
	m.rows[row.IpAddr] = *row
	m.byID[row.Id] = row.IpAddr
	return nil
}

func (m *benchIPMap) Delete(id int) error {
	if ip, ok := m.byID[id]; ok {
		m.remove(ip)
	}
	return nil
}

func (m *benchIPMap) ClaimIP(ip, nodeID, mac, group, username string, uniqueMac bool, expires time.Time) (bool, error) {
	if _, ok := m.rows[ip]; ok {
		return false, nil
	}
	m.put(IPMap{
		IpAddr: ip, NodeID: nodeID, MacAddr: mac, Group: group, Username: username,
		UniqueMac: uniqueMac, Status: "active", LeaseUntil: expires, LastLogin: time.Now(),
	})
	return true, nil
}

func (m *benchIPMap) TakeOver(id int, nodeID, mac, group, username string, expires time.Time) (bool, error) {
	ip, ok := m.byID[id]
	if !ok {
		return false, nil
	}
	row := m.rows[ip]
	if row.NodeID != "" && row.NodeID != "local" && row.NodeID != nodeID {
		return false, nil
	}
	row.NodeID = nodeID
	row.MacAddr = mac
	row.Group = group
	row.Username = username
	row.Status = "active"
	row.LeaseUntil = expires
	row.LastLogin = time.Now()
	m.rows[ip] = row
	return true, nil
}

func (m *benchIPMap) ReleaseLease(id int, nodeID string) (bool, error) {
	ip, ok := m.byID[id]
	if !ok || m.rows[ip].NodeID != nodeID {
		return false, nil
	}
	row := m.rows[ip]
	row.Status = "expired"
	row.LeaseUntil = time.Now()
	m.rows[ip] = row
	return true, nil
}

func (m *benchIPMap) ReleaseAddress(id int, nodeID, ip string) (bool, error) {
	return m.ReleaseLease(id, nodeID)
}

func benchIPPool(b *testing.B, maps *benchIPMap) *IPPool {
	b.Helper()
	orig := base.GetCfg()
	base.SetCfgForTest(&base.ServerConfig{
		Ipv4CIDR:    "10.0.0.0/16",
		Ipv4Gateway: "10.0.0.1",
		Ipv4Start:   "10.0.1.0",
		Ipv4End:     "10.0.255.254",
		IpLease:     86400,
	})
	b.Cleanup(func() { base.SetCfgForTest(orig) })

	pool := NewIPPool(maps)
	if err := pool.Init(); err != nil {
		b.Fatal(err)
	}
	return pool
}

func BenchmarkIPPoolAcquire(b *testing.B) {
	const startIP uint32 = 0x0a000100 // 10.0.1.0

	for _, size := range []int{100, 1000, 10000, 64000} {
		b.Run(fmt.Sprintf("active_%d", size), func(b *testing.B) {
			maps := newBenchIPMap()
			pool := benchIPPool(b, maps)
			for i := range size {
				ip := utils.Long2ip(startIP + uint32(i)).String()
				maps.put(IPMap{IpAddr: ip, Status: "active", LeaseUntil: time.Now().Add(time.Hour)})
				pool.leases.Hold(ip)
			}
			target := utils.Long2ip(startIP + uint32(size)).String()
			pool.Global.loopCurIp = startIP

			b.ResetTimer()
			for b.Loop() {
				if ip := pool.Acquire("bench-user", "00:15:5d:50:14:45", false, pool.Global); ip == nil {
					b.Fatal("expected free IP")
				}
				pool.leases.Free(target)
				maps.remove(target)
				pool.Global.loopCurIp = startIP
			}
		})

		b.Run(fmt.Sprintf("expired_%d", size), func(b *testing.B) {
			maps := newBenchIPMap()
			pool := benchIPPool(b, maps)
			for i := range size {
				ip := utils.Long2ip(startIP + uint32(i)).String()
				nodeID := "other-node"
				if i == size {
					nodeID = "local"
				}
				maps.put(IPMap{IpAddr: ip, NodeID: nodeID, Status: "expired", LeaseUntil: time.Now().Add(-time.Hour)})
			}
			target := utils.Long2ip(startIP + uint32(size)).String()
			pool.Global.loopCurIp = startIP

			b.ResetTimer()
			for b.Loop() {
				if ip := pool.Acquire("bench-user", "00:15:5d:50:14:46", false, pool.Global); ip == nil {
					b.Fatal("expected reclaimable IP")
				}
				pool.leases.Free(target)
				if row, ok := maps.rows[target]; ok {
					row.Status = "expired"
					row.LeaseUntil = time.Now().Add(-time.Hour)
					maps.rows[target] = row
				}
				pool.Global.loopCurIp = startIP
			}
		})
	}
}

func BenchmarkIsFakeIPDst(b *testing.B) {
	_, fakeNet, _ := net.ParseCIDR("10.0.0.0/24")
	pl := &Payload{LType: LTypeIPData, PType: 0x00, Data: benchV4Packet()}
	c := &ConnSession{
		ConnSettings: CopyConnSettings(&ConnSettings{EnableFakeDNS: true}),
		FakeDNS:      &FakeDNSManager{pool: &fakeIPPool{IPNet: fakeNet}},
	}
	for b.Loop() {
		c.IsFakeIPDst(pl)
	}
}

func BenchmarkParseV6Header(b *testing.B) {
	pkt := benchV6Packet()
	for b.Loop() {
		ParseV6Header(pkt)
	}
}

func BenchmarkCalculateChecksum(b *testing.B) {
	pkt := benchV6Packet()
	for b.Loop() {
		calculateChecksum(pkt)
	}
}

func BenchmarkPayloadPool(b *testing.B) {
	pool := NewBufferPool()
	for b.Loop() {
		pl := pool.GetPayload()
		pool.PutPayload(pl)
	}
}
