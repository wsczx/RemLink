package session

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"github.com/songgao/water/waterutil"
)

func buildV6Packet(nextHeader uint8, src, dst net.IP, payloadLen int) []byte {
	data := make([]byte, 40+payloadLen)
	data[0] = 0x60 // 版本=6
	binary.BigEndian.PutUint16(data[4:6], uint16(payloadLen))
	data[6] = nextHeader
	copy(data[8:24], src.To16())
	copy(data[24:40], dst.To16())
	return data
}

func TestParseV6Header_TCP(t *testing.T) {
	dst := net.ParseIP("2001:db8::1")
	pkt := buildV6Packet(6, net.ParseIP("2001:db8::2"), dst, 20)
	binary.BigEndian.PutUint16(pkt[40:42], 12345)
	binary.BigEndian.PutUint16(pkt[42:44], 443)

	info, ok := ParseV6Header(pkt)
	if !ok {
		t.Fatal("expected ok for valid TCP packet")
	}
	if info.Proto != 6 {
		t.Errorf("proto = %d, want 6", info.Proto)
	}
	if !info.Dst.Equal(dst) {
		t.Errorf("dst = %v, want %v", info.Dst, dst)
	}
	if info.SrcPort != 12345 || info.DstPort != 443 {
		t.Errorf("ports = %d/%d, want 12345/443", info.SrcPort, info.DstPort)
	}
}

func TestParseV6Header_UDP(t *testing.T) {
	pkt := buildV6Packet(17, net.ParseIP("2001:db8::2"), net.ParseIP("2001:db8::1"), 20)
	binary.BigEndian.PutUint16(pkt[40:42], 53)
	binary.BigEndian.PutUint16(pkt[42:44], 53)

	info, ok := ParseV6Header(pkt)
	if !ok {
		t.Fatal("expected ok for valid UDP packet")
	}
	if info.Proto != 17 {
		t.Errorf("proto = %d, want 17", info.Proto)
	}
	if info.SrcPort != 53 || info.DstPort != 53 {
		t.Errorf("ports = %d/%d, want 53/53", info.SrcPort, info.DstPort)
	}
}

func TestParseV6Header_ICMPv6(t *testing.T) {
	pkt := buildV6Packet(58, net.ParseIP("fe80::1"), net.ParseIP("fe80::2"), 8)
	info, ok := ParseV6Header(pkt)
	if !ok {
		t.Fatal("expected ok for valid ICMPv6 packet")
	}
	if info.Proto != 58 {
		t.Errorf("proto = %d, want 58 (ICMPv6)", info.Proto)
	}
	if info.SrcPort != 0 || info.DstPort != 0 {
		t.Errorf("ICMPv6 ports should be 0, got %d/%d", info.SrcPort, info.DstPort)
	}
}

func TestParseV6Header_WithHopByHop(t *testing.T) {
	pkt := make([]byte, 40+8+20)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], 28)
	pkt[6] = 0 // Hop-by-Hop
	pkt[40] = 6
	pkt[41] = 0 // Hdr Ext Len = 0
	binary.BigEndian.PutUint16(pkt[48:50], 1111)
	binary.BigEndian.PutUint16(pkt[50:52], 2222)

	info, ok := ParseV6Header(pkt)
	if !ok {
		t.Fatal("expected ok for packet with Hop-by-Hop ext header")
	}
	if info.Proto != 6 {
		t.Errorf("proto = %d, want 6 (after skipping Hop-by-Hop)", info.Proto)
	}
	if info.SrcPort != 1111 || info.DstPort != 2222 {
		t.Errorf("ports = %d/%d, want 1111/2222", info.SrcPort, info.DstPort)
	}
}

func TestParseV6Header_WithFragment(t *testing.T) {
	pkt := make([]byte, 40+8+20)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], 28)
	pkt[6] = 44 // Fragment
	pkt[40] = 6 // next header inside fragment header
	binary.BigEndian.PutUint16(pkt[48:50], 3333)
	binary.BigEndian.PutUint16(pkt[50:52], 4444)

	info, ok := ParseV6Header(pkt)
	if !ok {
		t.Fatal("expected ok for packet with Fragment ext header")
	}
	if info.Proto != 6 {
		t.Errorf("proto = %d, want 6 (after skipping Fragment)", info.Proto)
	}
	if info.SrcPort != 3333 || info.DstPort != 4444 {
		t.Errorf("ports = %d/%d, want 3333/4444", info.SrcPort, info.DstPort)
	}
}

func TestParseV6Header_RejectsTruncatedPayload(t *testing.T) {
	pkt := make([]byte, 40+8)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], 20)
	pkt[6] = 17
	if _, ok := ParseV6Header(pkt); ok {
		t.Fatal("expected false for payload shorter than declared length")
	}
}

func TestParseV6Header_RejectsNonInitialFragment(t *testing.T) {
	pkt := make([]byte, 40+8+20)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], 28)
	pkt[6] = 44
	pkt[40] = 6
	binary.BigEndian.PutUint16(pkt[42:44], 8) // offset=1
	info, ok := ParseV6Header(pkt)
	if !ok || !info.IsFragment || info.FragmentOffset == 0 || info.SrcPort != 0 || info.DstPort != 0 {
		t.Fatalf("expected non-initial fragment metadata without ports: %+v, ok=%v", info, ok)
	}
}

func TestParseV6Header_Malformed(t *testing.T) {
	if _, ok := ParseV6Header(make([]byte, 20)); ok {
		t.Error("expected false for too-short packet")
	}
	bad := make([]byte, 40)
	bad[0] = 0x40 // 版本=4
	if _, ok := ParseV6Header(bad); ok {
		t.Error("expected false for non-v6 packet")
	}
}

func mustCIDR(t *testing.T, s string) *net.IPNet {
	_, ipNet, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatalf("ParseCIDR(%s): %v", s, err)
	}
	return ipNet
}

func TestCheckLinkAcl_v6_NoRule(t *testing.T) {
	rp := &ConnSettings{LinkAcl: nil}
	pkt := buildV6Packet(6, net.ParseIP("2001:db8::2"), net.ParseIP("2001:db8::1"), 20)
	binary.BigEndian.PutUint16(pkt[42:44], 443)
	pl := &Payload{LType: LTypeIPData, PType: 0x00, Data: pkt}
	if !(&ConnSession{ConnSettings: CopyConnSettings(rp)}).CheckLinkAcl(pl) {
		t.Error("expected allow when no ACL rule configured")
	}
}

func TestCheckLinkAcl_v6_Allow(t *testing.T) {
	rp := &ConnSettings{
		LinkAcl: []AclRule{
			{
				Action:   aclAllow,
				Protocol: "tcp",
				IpProto:  waterutil.TCP,
				Val:      "2001:db8::/32",
				IpNet:    mustCIDR(t, "2001:db8::/32"),
				Port:     "443",
			},
		},
	}
	pkt := buildV6Packet(6, net.ParseIP("2001:db8::2"), net.ParseIP("2001:db8::1"), 20)
	binary.BigEndian.PutUint16(pkt[42:44], 443)
	pl := &Payload{LType: LTypeIPData, PType: 0x00, Data: pkt}
	if !(&ConnSession{ConnSettings: CopyConnSettings(rp)}).CheckLinkAcl(pl) {
		t.Error("expected allow for v6 dst in CIDR with matching port")
	}

	pkt2 := buildV6Packet(6, net.ParseIP("2001:db9::2"), net.ParseIP("2001:db9::1"), 20)
	binary.BigEndian.PutUint16(pkt2[42:44], 443)
	pl2 := &Payload{LType: LTypeIPData, PType: 0x00, Data: pkt2}
	if (&ConnSession{ConnSettings: CopyConnSettings(rp)}).CheckLinkAcl(pl2) {
		t.Error("expected deny for v6 dst outside CIDR")
	}
}

func TestCheckLinkAcl_v6_ICMP(t *testing.T) {
	rp := &ConnSettings{
		LinkAcl: []AclRule{
			{
				Action:   aclAllow,
				Protocol: "icmp",
				IpProto:  waterutil.ICMP,
				Val:      "2001:db8::/32",
				IpNet:    mustCIDR(t, "2001:db8::/32"),
			},
		},
	}
	pkt := buildV6Packet(58, net.ParseIP("2001:db8::2"), net.ParseIP("2001:db8::1"), 8)
	pl := &Payload{LType: LTypeIPData, PType: 0x00, Data: pkt}
	if !(&ConnSession{ConnSettings: CopyConnSettings(rp)}).CheckLinkAcl(pl) {
		t.Error("expected allow for ICMPv6 matched by icmp allow rule")
	}
}

func TestCheckLinkAcl_v6_MalformedDeny(t *testing.T) {
	rp := &ConnSettings{
		LinkAcl: []AclRule{
			{Action: aclAllow, Protocol: "tcp", IpProto: waterutil.TCP,
				Val: "2001:db8::/32", IpNet: mustCIDR(t, "2001:db8::/32")},
		},
	}
	bad := make([]byte, 20)
	bad[0] = 0x60 // 版本=6
	pl := &Payload{LType: LTypeIPData, PType: 0x00, Data: bad}
	if (&ConnSession{ConnSettings: CopyConnSettings(rp)}).CheckLinkAcl(pl) {
		t.Error("expected deny for malformed v6 packet (safe default)")
	}
}

// 回归：大端口范围（如 1-65535）不应展开成 map，否则会撑爆 MySQL TEXT 列
func TestCheckLinkAcl_LargePortRange(t *testing.T) {
	rp := &ConnSettings{
		LinkAcl: []AclRule{
			{
				Action:   aclAllow,
				Protocol: "tcp",
				IpProto:  waterutil.TCP,
				Val:      "203.0.113.0/24",
				IpNet:    mustCIDR(t, "203.0.113.0/24"),
				Port:     "1-65535",
			},
		},
	}

	data, err := json.Marshal(rp.LinkAcl)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > 1000 {
		t.Fatalf("link_acl 序列化体积过大(%d 字节)，大端口范围不应展开成 map", len(data))
	}
	if strings.Contains(string(data), `"ports"`) {
		t.Fatal("序列化不应包含展开后的 ports map 字段")
	}

	pkt := buildV4Packet(t, waterutil.TCP, net.ParseIP("203.0.113.5"), net.ParseIP("203.0.113.1"), 443)
	pl := &Payload{LType: LTypeIPData, PType: 0x00, Data: pkt}
	if !(&ConnSession{ConnSettings: CopyConnSettings(rp)}).CheckLinkAcl(pl) {
		t.Error("expected allow for port 443 within range 1-65535")
	}

	pkt2 := buildV4Packet(t, waterutil.TCP, net.ParseIP("203.0.113.5"), net.ParseIP("203.0.113.1"), 65535)
	pl2 := &Payload{LType: LTypeIPData, PType: 0x00, Data: pkt2}
	if !(&ConnSession{ConnSettings: CopyConnSettings(rp)}).CheckLinkAcl(pl2) {
		t.Error("expected allow for port 65535 (range upper bound)")
	}
}

func buildV4Packet(t *testing.T, proto waterutil.IPProtocol, src, dst net.IP, dstPort uint16) []byte {
	t.Helper()
	pkt := make([]byte, 40)
	pkt[0] = 0x45 // version=4, ihl=5
	switch proto {
	case waterutil.TCP:
		pkt[9] = 0x06
	case waterutil.UDP:
		pkt[9] = 0x11
	}
	copy(pkt[12:16], src.To4())
	copy(pkt[16:20], dst.To4())
	binary.BigEndian.PutUint16(pkt[20:22], 12345) // port
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	return pkt
}

func TestSourceIPAllowed(t *testing.T) {
	c := &ConnSession{IpAddr: net.ParseIP("10.9.0.2")}
	pl := &Payload{LType: LTypeIPData, PType: 0x00,
		Data: buildV4Packet(t, waterutil.TCP, net.ParseIP("10.9.0.2"), net.ParseIP("10.0.0.1"), 80)}
	if !c.SourceIPAllowed(pl) {
		t.Fatal("本会话源地址应放行")
	}
	pl.Data = buildV4Packet(t, waterutil.TCP, net.ParseIP("10.9.0.3"), net.ParseIP("10.0.0.1"), 80)
	if c.SourceIPAllowed(pl) {
		t.Fatal("伪造源地址应拒绝")
	}
}

func TestFakeIPDestinationUsesRealIPACL(t *testing.T) {
	_, pool, err := net.ParseCIDR("100.64.0.0/10")
	if err != nil {
		t.Fatal(err)
	}
	fakeDNS := &FakeDNSManager{
		pool:       &fakeIPPool{IPNet: pool},
		active:     map[string]*fakeIPEntry{"100.64.0.1": {Domain: "example.test", FakeIP: "100.64.0.1"}},
		ipToRealIP: map[string]string{"100.64.0.1": "10.0.0.9"},
	}
	c := &ConnSession{
		IpAddr:    net.ParseIP("10.9.0.2"),
		PayloadIn: make(chan *Payload, 1),
		CloseChan: make(chan struct{}),
		FakeDNS:   fakeDNS,
		ConnSettings: CopyConnSettings(&ConnSettings{
			EnableFakeDNS: true,
			LinkAcl: []AclRule{{
				Action: aclAllow, Protocol: "tcp", IpProto: waterutil.TCP,
				Val: "10.0.0.0/8", IpNet: mustCIDR(t, "10.0.0.0/8"), Port: "80",
			}},
		}),
	}

	allow := &Payload{LType: LTypeIPData, PType: 0x00,
		Data: buildV4Packet(t, waterutil.TCP, net.ParseIP("10.9.0.2"), net.ParseIP("100.64.0.1"), 80)}
	c.PayloadInbound(allow)
	if len(c.PayloadIn) != 1 {
		t.Fatal("fakeIP 命中的真实地址和端口应放行")
	}
	<-c.PayloadIn

	deny := &Payload{LType: LTypeIPData, PType: 0x00,
		Data: buildV4Packet(t, waterutil.TCP, net.ParseIP("10.9.0.2"), net.ParseIP("100.64.0.1"), 22)}
	c.PayloadInbound(deny)
	if len(c.PayloadIn) != 0 {
		t.Fatal("fakeIP 未命中真实 ACL 应拒绝")
	}
}
