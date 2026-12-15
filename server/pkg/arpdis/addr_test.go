package arpdis

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLookup(t *testing.T) {
	t.Parallel()
	assert := assert.New(t)
	ip := net.IPv4(192, 168, 10, 2)
	hw, _ := net.ParseMAC("08:00:27:a0:17:42")
	now := time.Now()
	addr1 := &Addr{
		IP:           ip,
		HardwareAddr: hw,
		Type:         TypeStatic,
		disTime:      now,
	}
	Add(addr1)
	addr2 := Lookup(ip, true)
	require.NotNil(t, addr2)
	assert.Equal(ip, addr2.IP)
	assert.Equal(hw, addr2.HardwareAddr)
	assert.Equal(TypeStatic, int(addr2.Type))
	addr3 := &Addr{
		IP:           ip,
		HardwareAddr: hw,
		Type:         TypeNormal,
		disTime:      now,
	}
	Add(addr3)
	addr4 := Lookup(ip, true)
	// 静态地址只能设置一次
	require.NotNil(t, addr4)
	assert.Equal(TypeStatic, int(addr4.Type))
	assert.NotEqual(addr3.Type, addr4.Type)
}
