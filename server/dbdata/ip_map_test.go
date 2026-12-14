package dbdata

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/pkg/utils"
)

// 非法 IPv4（"abc"、IPv6 地址）入库，可能导致 MAC 客户端登录时 IP 池分配 panic 且连接数泄漏
func TestSetIpMapValidation(t *testing.T) {
	ast := assert.New(t)
	preIpData(t)
	defer closeIpdata()

	err := IpMaps.SetIpMap(&IpMap{IpAddr: "192.168.3.100", MacAddr: "aa:bb:cc:dd:ee:01"})
	ast.Nil(err)

	err = IpMaps.SetIpMap(&IpMap{IpAddr: "abc", MacAddr: "aa:bb:cc:dd:ee:02"})
	ast.Error(err)

	err = IpMaps.SetIpMap(&IpMap{IpAddr: "2001:db8::1", MacAddr: "aa:bb:cc:dd:ee:03"})
	ast.Error(err)

	err = IpMaps.SetIpMap(&IpMap{IpAddr: "192.168.3.101", IpAddr6: "2001:db8:3::10", MacAddr: "aa:bb:cc:dd:ee:04"})
	ast.Nil(err)

	err = IpMaps.SetIpMap(&IpMap{IpAddr: "192.168.3.102", IpAddr6: "not-an-ip", MacAddr: "aa:bb:cc:dd:ee:05"})
	ast.Error(err)

	err = IpMaps.SetIpMap(&IpMap{IpAddr: "::ffff:192.168.3.103", MacAddr: "aa:bb:cc:dd:ee:06"})
	ast.Nil(err)
}

func TestClaimIPDuplicateReturnsNotClaimed(t *testing.T) {
	ast := assert.New(t)
	preIpData(t)
	defer closeIpdata()

	now := time.Now()
	row := &IpMap{IpAddr: "192.168.90.201", MacAddr: "aa:bb:cc:dd:ee:01", Group: "test",
		UniqueMac: true, Username: "u1", Status: "active", LastLogin: now}
	ok, err := IpMaps.ClaimIP(row.IpAddr, "node-a", row.MacAddr, row.Group, row.Username, true, now.Add(time.Hour))
	ast.NoError(err)
	ast.True(ok)

	ok, err = IpMaps.ClaimIP(row.IpAddr, "node-b", "aa:bb:cc:dd:ee:02", "test", "u2", true, now.Add(time.Hour))
	ast.NoError(err)
	ast.False(ok, "同 IP 重复抢占应返回未占用，不应报错")
}

func TestClaimExpiredLegacyRow(t *testing.T) {
	ast := assert.New(t)
	preIpData(t)
	defer closeIpdata()

	old := time.Now().Add(-time.Hour)
	row := &IpMap{
		IpAddr: "192.168.90.102", MacAddr: "04:7c:16:b8:fa:11", Group: "test",
		Username: "test", UniqueMac: true, LastLogin: old, LeaseUntil: old, Status: "expired",
	}
	ast.NoError(IpMaps.Insert(row))
	ast.Positive(row.Id)

	ok, err := IpMaps.ClaimExpired(row.Id, "node-a", "04:7c:16:b8:fa:12", "test", "new-user", time.Now().Add(time.Hour))
	ast.NoError(err)
	ast.True(ok)

	got, err := IpMaps.Get("ip_addr", "192.168.90.102")
	ast.NoError(err)
	ast.NotNil(got)
	ast.Equal("node-a", got.NodeID)
	ast.Equal("04:7c:16:b8:fa:12", got.MacAddr)
	ast.Equal("active", got.Status)
}

func TestRenewOwnedLegacyEmptyNode(t *testing.T) {
	ast := assert.New(t)
	preIpData(t)
	defer closeIpdata()

	row := &IpMap{
		IpAddr: "192.168.90.103", MacAddr: "04:7c:16:b8:fa:21", Group: "test",
		Username: "test", UniqueMac: true, LastLogin: time.Now(), Status: "active",
	}
	ast.NoError(IpMaps.Insert(row))

	ok, err := IpMaps.RenewOwned(row.Id, "node-a", time.Now().Add(time.Hour))
	ast.NoError(err)
	ast.True(ok)
}

func TestClaimExpiredSkipsActiveMacGroupConflict(t *testing.T) {
	ast := assert.New(t)
	preIpData(t)
	defer closeIpdata()

	ast.NoError(IpMaps.Insert(&IpMap{
		IpAddr: "192.168.90.110", MacAddr: "04:7c:16:b8:fa:31", Group: "ops",
		Username: "old", LastLogin: time.Now().Add(-time.Hour), LeaseUntil: time.Now().Add(-time.Hour), Status: "expired",
	}))
	target, err := IpMaps.Get("ip_addr", "192.168.90.110")
	ast.NoError(err)
	ast.NoError(IpMaps.Insert(&IpMap{
		IpAddr: "192.168.90.111", MacAddr: "04:7c:16:b8:fa:31", Group: "",
		Username: "active", LastLogin: time.Now(), LeaseUntil: time.Now().Add(time.Hour), Status: "active",
	}))

	ok, err := IpMaps.ClaimExpired(target.Id, "node-a", "04:7c:16:b8:fa:31", "", "new", time.Now().Add(time.Hour))
	ast.NoError(err)
	ast.False(ok)

	active, err := IpMaps.Get("ip_addr", "192.168.90.111")
	ast.NoError(err)
	ast.Equal("active", active.Status)
}

func TestClaimExpiredRemovesExpiredMacGroupConflict(t *testing.T) {
	ast := assert.New(t)
	preIpData(t)
	defer closeIpdata()

	ast.NoError(IpMaps.Insert(&IpMap{
		IpAddr: "192.168.90.112", MacAddr: "04:7c:16:b8:fa:41", Group: "ops",
		Username: "old", LastLogin: time.Now().Add(-time.Hour), LeaseUntil: time.Now().Add(-time.Hour), Status: "expired",
	}))
	target, err := IpMaps.Get("ip_addr", "192.168.90.112")
	ast.NoError(err)
	ast.NoError(IpMaps.Insert(&IpMap{
		IpAddr: "192.168.90.113", MacAddr: "04:7c:16:b8:fa:41", Group: "",
		Username: "old", LastLogin: time.Now().Add(-time.Hour), LeaseUntil: time.Now().Add(-time.Hour), Status: "expired",
	}))

	ok, err := IpMaps.ClaimExpired(target.Id, "node-a", "04:7c:16:b8:fa:41", "", "new", time.Now().Add(time.Hour))
	ast.NoError(err)
	ast.True(ok)

	conflict, err := IpMaps.Get("ip_addr", "192.168.90.113")
	ast.Error(err)
	ast.True(utils.CheckErrNotFound(err))
	ast.Nil(conflict)
}
