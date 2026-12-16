package dbtest

import (
	"os"
	"path"
	"strings"
	"testing"

	"xorm.io/xorm"

	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/notify"
)

var testDB *dbdata.DB

// 返回当前测试数据库
func DB() *dbdata.DB { return testDB }

// 构造临时存储集合并在用例结束时释放其 worker pool
func NewStores(t *testing.T) *dbdata.Stores {
	t.Helper()
	stores := dbdata.NewStores(testDB)
	t.Cleanup(stores.Release)
	return stores
}

func resetDialectDB(t *testing.T, dbType, dbSource string) {
	t.Helper()
	engine, err := xorm.NewEngine(dbType, dbSource)
	if err != nil {
		t.Fatalf("连接测试数据库失败: %v", err)
	}
	defer engine.Close()
	if err := engine.DropTables(dbdata.TableModels()...); err != nil {
		t.Fatalf("清理测试数据库失败: %v", err)
	}
}

// 为每个用例初始化数据库，t.Cleanup 自动收尾
// 默认使用独立临时 sqlite；REMLINK_TEST_DB / REMLINK_TEST_DSN 可指定外部方言
// 注意：改写全局配置与 DB，禁止调用方使用 t.Parallel()
func SetupDB(t *testing.T) {
	t.Helper()
	snapshot := *base.GetCfg()
	t.Cleanup(func() { base.SetCfgForTest(&snapshot) })

	tmpDir := t.TempDir()
	dbType := strings.TrimSpace(os.Getenv("REMLINK_TEST_DB"))
	dbSource := strings.TrimSpace(os.Getenv("REMLINK_TEST_DSN"))
	if dbType == "" || dbType == "sqlite3" {
		dbType = "sqlite3"
		dbSource = path.Join(tmpDir, "remlink_test.db")
	} else if dbSource == "" {
		t.Fatalf("REMLINK_TEST_DB=%s 需要设置 REMLINK_TEST_DSN", dbType)
	}

	base.UpdateCfg(func(c *base.ServerConfig) {
		c.DbType = dbType
		c.DbSource = dbSource
		c.FilesPath = path.Join(tmpDir, "files")
		c.WebVpnDomain = "wv.example.com"
		c.JwtSecret = "unit-test-secret"
	})
	base.ReinitLog() // 初始化日志器，避免 base.Info/Error 在测试中 nil panic
	if dbType != "sqlite3" {
		resetDialectDB(t, dbType, dbSource)
	}
	dbdata.ResetTestDB()
	db, err := dbdata.Open()
	if err != nil {
		t.Fatalf("初始化测试数据库失败: %v", err)
	}
	dbdata.SetTestDB(db)
	if err := dbdata.Start(); err != nil {
		t.Fatalf("初始化测试数据失败: %v", err)
	}
	testDB = db
	dbdata.WebVpn.RevokeReset()
	notify.SetLoader(dbdata.NotifyLoader{})
	t.Cleanup(func() {
		// 用例可能抬高整用户吊销阈值，复位避免影响后续用例
		dbdata.WebVpn.RevokeReset()
		_ = dbdata.Stop()
		testDB = nil
	})
}
