package dbdata

type Stores struct {
	DB                *DB
	Users             *UserStore
	Groups            *GroupStore
	Policies          *PolicyStore
	Settings          *SettingStore
	Providers         *ProviderStore
	IpMaps            *IpMapStore
	AdminLogs         *AdminOpLogStore
	Audits            *AccessAuditStore
	Certs             *CertStore
	WebVpn            *WebVpnStore
	Secrets           *SecretStore
	StatsInfo         *StatsInfo
	UserActLogs       *UserActLogProcess
	ClusterNodes      *ClusterNodeStore
	ClusterSessions   *ClusterSessionStore
	ClusterCommands   *ClusterCommandStore
	ConfigRevisions   *ConfigRevisionStore
	ClusterIdentities *ClusterIdentityStore
	ClusterLocks      *ClusterLockStore
	ClusterConfigs    *ClusterConfigStore
}

func NewStores(db *DB) *Stores {
	return &Stores{
		DB:                db,
		Users:             NewUserStore(db),
		Groups:            NewGroupStore(db),
		Policies:          NewPolicyStore(db),
		Settings:          NewSettingStore(db),
		Providers:         NewProviderStore(db),
		IpMaps:            NewIpMapStore(db),
		AdminLogs:         NewAdminOpLogStore(db),
		Audits:            NewAccessAuditStore(db),
		Certs:             NewCertStore(db),
		WebVpn:            NewWebVpnStore(db),
		Secrets:           NewSecretStore(db),
		StatsInfo:         NewStatsInfo(db),
		UserActLogs:       NewUserActLogProcess(db),
		ClusterNodes:      NewClusterNodeStore(db),
		ClusterSessions:   NewClusterSessionStore(db),
		ClusterCommands:   NewClusterCommandStore(db),
		ConfigRevisions:   NewConfigRevisionStore(db),
		ClusterIdentities: NewClusterIdentityStore(db),
		ClusterLocks:      NewClusterLockStore(db),
		ClusterConfigs:    NewClusterConfigStore(db),
	}
}

func (s *Stores) Release() {
	if s != nil && s.UserActLogs != nil && s.UserActLogs.Pool != nil {
		s.UserActLogs.Pool.Release()
	}
}

func SetStores(s *Stores) {
	if s == nil {
		return
	}
	if UserActLogIns != nil && UserActLogIns != s.UserActLogs && UserActLogIns.Pool != nil {
		UserActLogIns.Pool.Release()
	}
	Users = s.Users
	Groups = s.Groups
	Policies = s.Policies
	Settings = s.Settings
	Providers = s.Providers
	IpMaps = s.IpMaps
	AdminLogs = s.AdminLogs
	Audits = s.Audits
	Certs = s.Certs
	WebVpn = s.WebVpn
	Secrets = s.Secrets
	StatsInfoIns = s.StatsInfo
	UserActLogIns = s.UserActLogs
	ClusterNodes = s.ClusterNodes
	ClusterSessions = s.ClusterSessions
	ClusterCommands = s.ClusterCommands
	ConfigRevisions = s.ConfigRevisions
	ClusterIdentities = s.ClusterIdentities
	ClusterLocks = s.ClusterLocks
	ClusterConfigs = s.ClusterConfigs
}
