package dbdata

import (
	"errors"

	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/security"
	"github.com/wsczx/remlink/pkg/utils"
)

// 建立数据库连接
func Open() (*Engine, error) {
	security.SetDir(".")
	if err := security.LoadKey(); err != nil {
		return nil, err
	}
	return connectDatabase()
}

func Start(db *DB) error {
	if db == nil || db.Engine() == nil || db.Engine().engine == nil {
		return errors.New("数据库未绑定")
	}
	if err := initData(db); err != nil {
		return err
	}
	// 读取持久化配置；首次启动时以当前默认配置写库
	sc := &SettingServerConfig{}
	if err := db.Settings.Get(sc); err != nil {
		if !utils.CheckErrNotFound(err) {
			return err
		}
		sc.Config = *base.GetCfg()
		base.CompleteConfig(&sc.Config)
		if err := db.Settings.save(sc); err != nil {
			return err
		}
	}

	persisted := sc.Config
	row, err := db.ClusterConfigs.Get()
	if err != nil {
		return err
	}
	if row == nil && sc.Config.ClusterMode {
		row, err = db.ClusterConfigs.Init(sc.Config, base.GetCfg().NodeID)
		if err != nil {
			return err
		}
	}
	if row != nil {
		cfg, err := db.ClusterConfigs.Snapshot(row)
		if err != nil {
			return err
		}
		keepLocalConfigFields(&cfg, sc.Config)
		persisted = cfg
		db.ClusterConfigs.SetApplied(row.Revision, row.ConfigHash)
		base.LoadPersistedClusterConfig(cfg, localConfigFields)
	} else {
		base.LoadPersistedConfig(persisted)
	}
	db.WebVpn.LoadRevoke()
	db.Groups.SyncLdapUsers()
	db.Groups.SyncWXworkUsers()
	db.Groups.SyncFeishuUsers()
	return nil
}

func Stop() error {
	if adminOpLogPool != nil {
		adminOpLogPool.Release()
	}
	s := getEngine()
	if s == nil || s.engine == nil {
		return nil
	}
	return s.engine.Close()
}
