package dbdata

import (
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"path"
	"testing"
	"xorm.io/xorm"
)

type testAuthStub struct {
	name string
}

func (a *testAuthStub) Name() string { return a.name }
func (a *testAuthStub) Authenticate(*auth.Context) (auth.StepResult, error) {
	return auth.StepPass, nil
}

func preIpData(t *testing.T) {
	// 注册认证器
	for _, name := range []string{"local", "ldap", "radius", "otp", "cert", "saml", "wxwork", "feishu"} {
		if !auth.Registry.IsRegistered(name) {
			n := name
			auth.Registry.Register(n, func() auth.Authenticator { return &testAuthStub{name: n} })
		}
	}

	tmpDb := path.Join(t.TempDir(), "remlink_test.db")
	base.UpdateCfg(func(c *base.ServerConfig) {
		c.DbType = "sqlite3"
		c.DbSource = tmpDb
	})
	ResetTestEngine()
	db, err := connectDatabase()
	if err != nil {
		t.Fatal(err)
	}
	SetTestEngine(db)
}

func closeIpdata() {
	getEngine().Engine().Close()
	// 数据库文件由 t.TempDir() 自动清理
}

func TestDb(t *testing.T) {
	ast := assert.New(t)
	preIpData(t)
	defer closeIpdata()

	u := User{Username: "a"}
	err := testDB(t).Users.Insert(&u)
	ast.Nil(err)

	ast.Equal(u.Id, 1)
}

func TestSetEngineSameInstanceKeepsLoadedConfigState(t *testing.T) {
	preIpData(t)
	defer closeIpdata()

	db := getEngine()
	require.NotNil(t, db)

	testDB(t).ClusterConfigs.SetApplied(42, "test-hash")
	defer testDB(t).ClusterConfigs.SetApplied(0, "")

	SetEngine(db)

	rev, hash := testDB(t).ClusterConfigs.Applied()
	assert.Equal(t, int64(42), rev)
	assert.Equal(t, "test-hash", hash)
}

func TestSetEngineRejectsRuntimeRebind(t *testing.T) {
	preIpData(t)
	defer closeIpdata()

	original := getEngine()
	e, err := xorm.NewEngine("sqlite3", ":memory:")
	require.NoError(t, err)
	defer e.Close()
	replacement := NewEngine(e)

	SetEngine(replacement)
	assert.Same(t, original, getEngine())
}
