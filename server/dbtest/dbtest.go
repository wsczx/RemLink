package dbtest

import (
	"os"
	"path"
	"strings"
	"sync"
	"testing"

	"xorm.io/xorm"

	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/notify"
)

var testDBs sync.Map

// 返回当前用例绑定数据库的底层 Engine
func Engine(t *testing.T) *dbdata.Engine {
	t.Helper()
	return DB(t).Engine()
}

// 返回当前用例绑定的存储实例
func DB(t *testing.T) *dbdata.DB {
	t.Helper()
	name := t.Name()
	for {
		if v, ok := testDBs.Load(name); ok {
			return v.(*dbdata.DB)
		}
		i := strings.LastIndex(name, "/")
		if i < 0 {
			break
		}
		name = name[:i]
	}
	t.Fatal("当前用例未调用 dbtest.SetupDB")
	return nil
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
// 注意：改写全局配置与 Engine，禁止调用方使用 t.Parallel()
func SetupDB(t *testing.T) *dbdata.DB {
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
	dbdata.ResetTestEngine()
	engine, err := dbdata.Open()
	if err != nil {
		t.Fatalf("初始化测试数据库失败: %v", err)
	}
	dbdata.SetTestEngine(engine)
	db := dbdata.NewDB(engine)
	if err := dbdata.Start(db); err != nil {
		t.Fatalf("初始化测试数据失败: %v", err)
	}
	testDBs.Store(t.Name(), db)
	db.WebVpn.RevokeReset()
	notify.SetLoader(dbdata.NewNotifyLoader(db.Settings))
	t.Cleanup(func() {
		// 等待启动期异步同步结束，避免关库后仍访问数据库
		dbdata.WaitStartupSync()
		// 用例可能抬高整用户吊销阈值，复位避免影响后续用例
		db.WebVpn.RevokeReset()
		db.Release()
		_ = db.Close()
		testDBs.Delete(t.Name())
	})
	return db
}
