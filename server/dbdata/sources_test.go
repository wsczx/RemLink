package dbdata

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/session"
	"xorm.io/xorm"
)

// 适配器持有各自的 DB，SetDB 重绑全局不影响已构造的实例
func TestSourcesBindToOwnDB(t *testing.T) {
	e1, err := xorm.NewEngine("sqlite3", ":memory:")
	assert.NoError(t, err)
	defer e1.Close()
	e2, err := xorm.NewEngine("sqlite3", ":memory:")
	assert.NoError(t, err)
	defer e2.Close()

	db1, db2 := NewDB(e1), NewDB(e2)
	original := getDB()
	stores1 := NewStores(db1)
	defer stores1.Release()
	authSources := NewAuthSources(stores1)
	sessionSources := NewSessionSources(stores1)

	// 全局切到 db2，已构造的适配器仍应读 db1
	SetTestDB(db2)

	assert.Same(t, db1, authSources.Users.(*AuthUsers).users().database())
	assert.Same(t, db1, authSources.Groups.(*AuthGroups).groups().database())
	assert.Same(t, db1, authSources.Providers.(*AuthProviders).providers().database())
	assert.Same(t, db1, authSources.Certificates.(*AuthCertificates).certs().database())
	assert.Same(t, db1, sessionSources.Users.(*SessionUsers).users().database())
	assert.Same(t, db1, sessionSources.Groups.(*SessionGroups).groups().database())
	assert.Same(t, db1, sessionSources.Policies.(*SessionPolicies).policies().database())
	assert.Same(t, db1, sessionSources.IPMaps.(*SessionIPMaps).maps().database())
	assert.Same(t, db1, sessionSources.Audit.(*SessionAudit).logs.database())
	assert.Same(t, db1, sessionSources.Metrics.(*SessionMetrics).stats.database())

	// 适配器绑定独立数据库
	stores2 := NewStores(db2)
	defer stores2.Release()
	fresh := NewAuthSources(stores2)
	assert.Same(t, db2, fresh.Users.(*AuthUsers).users().database())
	assert.Panics(t, func() { AuthUsers{}.users() })

	// 恢复全局，避免污染其他用例
	SetTestDB(original)
}

// 接口类型确认（编译期断言）
var (
	_ auth.Users        = AuthUsers{}
	_ auth.Groups       = AuthGroups{}
	_ auth.Providers    = AuthProviders{}
	_ auth.Certificates = AuthCertificates{}
	_ session.Users     = SessionUsers{}
	_ session.Groups    = SessionGroups{}
	_ session.Policies  = SessionPolicies{}
	_ session.Audit     = SessionAudit{}
	_ session.Metrics   = &SessionMetrics{}
	_ session.IPMaps    = SessionIPMaps{}
)

func TestSessionMetricsRealtimeVisibleToStatsInfo(t *testing.T) {
	preIpData(t)
	defer closeIpdata()
	stores := NewStores(getDB())
	defer stores.Release()
	sources := NewSessionSources(stores)
	sources.Metrics.Update(false, session.StatsSample{
		At:        1,
		Online:    "7",
		NumGroups: "realtime-owner",
	})

	result, err := StatsInfoIns.GetData("online", "rt")
	assert.NoError(t, err)
	assert.NotEmpty(t, result)
	last, ok := result[len(result)-1].(StatsOnline)
	assert.True(t, ok)
	assert.Equal(t, "realtime-owner", last.NumGroups)
}

func TestSessionIPMapsRequiresDatabase(t *testing.T) {
	assert.Panics(t, func() { SessionIPMaps{}.maps() })
}
