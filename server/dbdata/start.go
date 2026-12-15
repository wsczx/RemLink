package dbdata

import (
	"errors"

	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/security"
	"github.com/wsczx/remlink/pkg/utils"
)

// 建立数据库连接
func Open() (*DB, error) {
	security.SetDir(".")
	if err := security.LoadKey(); err != nil {
		return nil, err
	}
	return connectDatabase()
}

func Start() error {
	if getDB() == nil || getDB().engine == nil {
		return errors.New("数据库未绑定")
	}
	if err := initData(); err != nil {
		return err
	}
	// 读取持久化配置；首次启动时以当前默认配置写库
	sc := &SettingServerConfig{}
	if err := Settings.Get(sc); err != nil {
		if !utils.CheckErrNotFound(err) {
			return err
		}
		sc.Config = *base.GetCfg()
		base.CompleteConfig(&sc.Config)
		if err := Settings.save(sc); err != nil {
			return err
		}
	}

	persisted := sc.Config
	row, err := ClusterConfigs.Get()
	if err != nil {
		return err
	}
	if row == nil && sc.Config.ClusterMode {
		row, err = ClusterConfigs.Init(sc.Config, base.GetCfg().NodeID)
		if err != nil {
			return err
		}
	}
	if row != nil {
		cfg, err := ClusterConfigs.Snapshot(row)
		if err != nil {
			return err
		}
		keepLocalConfigFields(&cfg, sc.Config)
		persisted = cfg
		ClusterConfigs.SetApplied(row.Revision, row.ConfigHash)
		base.LoadPersistedClusterConfig(cfg, localConfigFields)
	} else {
		base.LoadPersistedConfig(persisted)
	}
	WebVpn.LoadRevoke()
	Groups.SyncLdapUsers()
	Groups.SyncWXworkUsers()
	Groups.SyncFeishuUsers()
	return nil
}

func Stop() error {
	if UserActLogIns != nil && UserActLogIns.Pool != nil {
		UserActLogIns.Pool.Release()
	}
	if adminOpLogPool != nil {
		adminOpLogPool.Release()
	}
	s := getDB()
	if s == nil || s.engine == nil {
		return nil
	}
	return s.engine.Close()
}
