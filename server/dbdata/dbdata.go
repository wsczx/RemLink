package dbdata

type DB struct {
	engine            *Engine
	Users             *Users
	Groups            *Groups
	Policies          *Policies
	Settings          *Settings
	Providers         *Providers
	IpMaps            *IpMaps
	AdminLogs         *AdminLogs
	Audits            *Audits
	Certs             *Certs
	WebVpn            *WebVpn
	Secrets           *Secrets
	Stats             *Stats
	UserActLogs       *UserActLogs
	ClusterNodes      *ClusterNodes
	ClusterSessions   *ClusterSessions
	ClusterCommands   *ClusterCommands
	ConfigRevisions   *ConfigRevisions
	ClusterIdentities *ClusterIdentities
	ClusterLocks      *ClusterLocks
	ClusterConfigs    *ClusterConfigs
	Backups           *Backups
}

func NewDB(engine *Engine) *DB {
	db := &DB{engine: engine}
	db.Users = NewUsers(db)
	db.Groups = NewGroups(db)
	db.Policies = NewPolicies(db)
	db.Settings = NewSettings(db)
	db.Providers = NewProviders(db)
	db.IpMaps = NewIpMaps(db)
	db.AdminLogs = NewAdminLogs(db)
	db.Audits = NewAudits(db)
	db.Certs = NewCerts(db)
	db.WebVpn = NewWebVpn(db)
	db.Secrets = NewSecrets(db)
	db.Stats = NewStats(db)
	db.UserActLogs = NewUserActLogs(db)
	db.ClusterNodes = NewClusterNodes(db)
	db.ClusterSessions = NewClusterSessions(db)
	db.ClusterCommands = NewClusterCommands(db)
	db.ConfigRevisions = NewConfigRevisions(db)
	db.ClusterIdentities = NewClusterIdentities(db)
	db.ClusterLocks = NewClusterLocks(db)
	db.ClusterConfigs = NewClusterConfigs(db)
	db.Backups = NewBackups(db)
	return db
}

func (s *DB) Engine() *Engine { return s.engine }

func (s *DB) Release() {
	if s != nil && s.UserActLogs != nil && s.UserActLogs.Pool != nil {
		s.UserActLogs.Pool.Release()
	}
}
