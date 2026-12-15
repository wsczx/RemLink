package dbdata

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "github.com/denisenkom/go-mssqldb"
	_ "github.com/go-sql-driver/mysql"
	_ "github.com/lib/pq"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/utils"
	"xorm.io/xorm"
	"xorm.io/xorm/core"
	"xorm.io/xorm/dialects"
)

var (
	db         atomic.Pointer[DB]
	storeBound atomic.Bool
	initMu     sync.Mutex
)

func getDB() *DB {
	return db.Load()
}

// 初始化期绑定持久化，运行期重复调用不重绑
func SetDB(s *DB) {
	if s == nil || s.engine == nil {
		return
	}
	if db.Load() == s {
		return
	}
	if storeBound.Load() {
		return
	}
	db.Store(s)
	bindGlobalStores(s)
	storeBound.Store(true)
}

// 测试专用：清除初始化绑定标记，允许下一个用例重新走初始化流程
func ResetTestDB() {
	db.Store(nil)
	storeBound.Store(false)
}

// 测试专用：允许切换全局 DB 以验证 Store 注入边界
func SetTestDB(s *DB) {
	db.Store(s)
	bindGlobalStores(s)
	SetBackups(NewBackupManager(s))
	storeBound.Store(true)
}

func bindGlobalStores(s *DB) {
	if s == nil || s.engine == nil {
		return
	}
	Users = NewUserStore(s)
	Groups = NewGroupStore(s)
	Policies = NewPolicyStore(s)
	Settings = NewSettingStore(s)
	Providers = NewProviderStore(s)
	IpMaps = NewIpMapStore(s)
	AdminLogs = NewAdminOpLogStore(s)
	Audits = NewAccessAuditStore(s)
	Certs = NewCertStore(s)
	WebVpn = NewWebVpnStore(s)
	Secrets = NewSecretStore(s)
	StatsInfoIns = NewStatsInfo(s)
	ClusterNodes = NewClusterNodeStore(s)
	ClusterSessions = NewClusterSessionStore(s)
	ClusterCommands = NewClusterCommandStore(s)
	ConfigRevisions = NewConfigRevisionStore(s)
	ClusterIdentities = NewClusterIdentityStore(s)
	ClusterLocks = NewClusterLockStore(s)
	ClusterConfigs = NewClusterConfigStore(s)
	if UserActLogIns != nil && UserActLogIns.Pool != nil {
		UserActLogIns.Pool.Release()
	}
	UserActLogIns = NewUserActLogProcess(s)
}

func TableModels() []any {
	return []any{
		&User{},
		&Setting{},
		&Group{},
		&IpMap{},
		&AccessAudit{},
		&AdminOpLog{},
		&Policy{},
		&StatsNetwork{},
		&StatsCpu{},
		&StatsMem{},
		&StatsOnline{},
		&UserActLog{},
		&PasswordReset{},
		&ClientCertData{},
		&Provider{},
		&WebVpnApp{},
		&WebVpnAudit{},
		&WebVpnRevoke{},
		&TrafficSettlement{},
		&ClusterNode{},
		&ClusterSession{},
		&ClusterCommand{},
		&ConfigRevision{},
		&ClusterIdentity{},
		&ClusterLock{},
		&ClusterConfig{},
	}
}

func connectDatabase() (*DB, error) {
	var err error
	var engine *xorm.Engine
	dbType := base.GetCfg().DbType
	dbSource := base.GetCfg().DbSource

	if dbType == "sqlite3" {
		if dbSource != ":memory:" && !strings.HasPrefix(dbSource, "file:") {
			dbSource = "file:" + dbSource
		}
		if !strings.Contains(dbSource, "_busy_timeout=") {
			sep := "?"
			if strings.Contains(dbSource, "?") {
				sep = "&"
			}
			dbSource += sep + "_busy_timeout=5000"
		}

		sqlDB, dErr := newRetrySqliteDB(dbSource)
		if dErr != nil {
			return nil, dErr
		}
		dialect, dErr := dialects.OpenDialect(dbType, dbSource)
		if dErr != nil {
			return nil, dErr
		}
		engine, err = xorm.NewEngineWithDialectAndDB(dbType, dbSource, dialect, core.FromDB(sqlDB))
	} else {
		engine, err = xorm.NewEngine(dbType, dbSource)
	}
	if err != nil {
		return nil, err
	}

	engine.DatabaseTZ = time.Local
	engine.TZLocation = time.Local

	if base.GetCfg().ShowSQL {
		engine.ShowSQL(true)
	}

	if err = engine.Sync2(TableModels()...); err != nil {
		return nil, err
	}
	return NewDB(engine), nil
}

func initData() error {
	initMu.Lock()
	defer initMu.Unlock()

	install := &SettingInstall{}
	err := Settings.Get(install)

	if err == nil && install.Installed {
		return nil
	}
	if err != nil && !utils.CheckErrNotFound(err) {
		return err
	}
	return addInitData()
}

func addInitData() error {
	sess := getDB().Engine().NewSession()
	defer sess.Close()
	if err := sess.Begin(); err != nil {
		return err
	}
	defer sess.Rollback()

	cfg, err := addInitDataTx(sess)
	if err != nil {
		return err
	}
	if err := sess.Commit(); err != nil {
		return err
	}
	base.LoadPersistedConfig(cfg)
	return nil
}

func addInitDataTx(sess *xorm.Session) (base.ServerConfig, error) {
	cfg := *base.GetCfg()
	base.CompleteConfig(&cfg)

	for _, v := range defaultSettings(cfg) {
		if err := Settings.sessAddIfAbsent(sess, v); err != nil {
			return cfg, err
		}
	}
	if err := seedPoliciesGroupsTx(sess); err != nil {
		return cfg, err
	}
	if err := Settings.SessUpsert(sess, &SettingInstall{Installed: true}); err != nil {
		return cfg, err
	}
	return cfg, nil
}
