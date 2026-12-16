package dbdata

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/session"
	"xorm.io/xorm"
)

// 适配器持有各自的 DB，SetEngine 重绑全局不影响已构造的实例
func TestSourcesBindToOwnDB(t *testing.T) {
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
	authSources := NewAuthSources(db1)
	sessionSources := NewSessionSources(db1)

	// 全局切到 engine2，已构造的适配器仍应读 engine1
	SetTestEngine(engine2)

	assert.Same(t, engine1, authSources.Users.(*AuthUsers).users().engine())
	assert.Same(t, engine1, authSources.Groups.(*AuthGroups).groups().engine())
	assert.Same(t, engine1, authSources.Providers.(*AuthProviders).providers().engine())
	assert.Same(t, engine1, authSources.Certificates.(*AuthCertificates).certs().engine())
	assert.Same(t, engine1, sessionSources.Users.(*SessionUsers).users().engine())
	assert.Same(t, engine1, sessionSources.Groups.(*SessionGroups).groups().engine())
	assert.Same(t, engine1, sessionSources.Policies.(*SessionPolicies).policies().engine())
	assert.Same(t, engine1, sessionSources.IPMaps.(*SessionIPMaps).maps().engine())
	assert.Same(t, engine1, sessionSources.Audit.(*SessionAudit).logs.engine())
	assert.Same(t, engine1, sessionSources.Metrics.(*SessionMetrics).stats.engine())

	// 适配器绑定独立数据库
	db2 := NewDB(engine2)
	defer db2.Release()
	fresh := NewAuthSources(db2)
	assert.Same(t, engine2, fresh.Users.(*AuthUsers).users().engine())
	assert.Panics(t, func() { AuthUsers{}.users() })

	// 恢复全局，避免污染其他用例
	SetTestEngine(original)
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
	db := NewDB(getEngine())
	defer db.Release()
	sources := NewSessionSources(db)
	sources.Metrics.Update(false, session.StatsSample{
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

func TestSessionIPMapsRequiresDatabase(t *testing.T) {
	assert.Panics(t, func() { SessionIPMaps{}.maps() })
}
