package dbdata

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/session"
	"xorm.io/xorm"
)

// Data 直接持有 Store，SetEngine 重绑全局不影响已构造的实例
func TestDataBindToOwnDB(t *testing.T) {
	e1, err := xorm.NewEngine("sqlite3", ":memory:")
	assert.NoError(t, err)
	defer e1.Close()
	e2, err := xorm.NewEngine("sqlite3", ":memory:")
	assert.NoError(t, err)
	defer e2.Close()

	engine1, engine2 := NewEngine(e1), NewEngine(e2)
	original := getEngine()
	db1 := NewDB(engine1)
	defer db1.Release()
	authData := NewAuthData(db1)
	sessionData := NewSessionData(db1)

	// 全局切到 engine2，已构造的 Data 仍应读 engine1
	SetTestEngine(engine2)

	assert.Same(t, db1.Users, authData.Users)
	assert.Same(t, db1.Groups, authData.Groups)
	assert.Same(t, db1.Providers, authData.Providers)
	assert.Same(t, db1.Certs, authData.Certificates)
	assert.Same(t, db1.Users, sessionData.Users)
	assert.Same(t, db1.Groups, sessionData.Groups)
	assert.Same(t, db1.Policies, sessionData.Policies)
	assert.Same(t, db1.IpMaps, sessionData.IPMaps)
	assert.Same(t, db1.UserActLogs, sessionData.Audit)
	assert.Same(t, db1.Stats, sessionData.Metrics)

	// 独立 DB 构造独立 Data
	db2 := NewDB(engine2)
	defer db2.Release()
	fresh := NewAuthData(db2)
	assert.Same(t, db2.Users, fresh.Users)

	// 恢复全局，避免污染其他用例
	SetTestEngine(original)
}

func TestSessionMetricsRealtimeVisibleToStatsInfo(t *testing.T) {
	preIpData(t)
	defer closeIpdata()
	db := NewDB(getEngine())
	defer db.Release()
	data := NewSessionData(db)
	data.Metrics.Update(false, session.StatsSample{
		At:        1,
		Online:    "7",
		NumGroups: "realtime-owner",
	})

	result, err := testDB(t).Stats.GetData("online", "rt")
	assert.NoError(t, err)
	assert.NotEmpty(t, result)
	last, ok := result[len(result)-1].(StatsOnline)
	assert.True(t, ok)
	assert.Equal(t, "realtime-owner", last.NumGroups)
}
