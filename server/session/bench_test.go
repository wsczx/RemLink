package session

import (
	"encoding/binary"
	"net"
	"testing"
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
