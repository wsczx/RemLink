package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/cluster"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/dbtest"
	"github.com/wsczx/remlink/session"
)

func TestClusterRPCExecuteRejectsUnauthorized(t *testing.T) {
	dbtest.SetupDB(t)
	body := `{"request_id":"r1","node_id":"node-a","action":"drain_node","payload":{}}`

	t.Run("集群未启用", func(t *testing.T) {
		base.UpdateCfg(func(c *base.ServerConfig) { c.ClusterMode = false })
		api := &Api{Cluster: cluster.NewManager("node-a", session.NewSessionManager(nil), cluster.Tables{
			Nodes: dbdata.NewClusterNodeStore(dbtest.DB()), Commands: dbdata.NewClusterCommandStore(dbtest.DB()),
			Locks: dbdata.NewClusterLockStore(dbtest.DB()), Sessions: dbdata.NewClusterSessionStore(dbtest.DB()),
			Configs: dbdata.NewClusterConfigStore(dbtest.DB()), Identities: dbdata.NewClusterIdentityStore(dbtest.DB()),
		})}
		w := httptest.NewRecorder()
		api.ClusterRPCExecute(w, httptest.NewRequest(http.MethodPost, "/cluster/rpc/execute", strings.NewReader(body)))
		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	})

	t.Run("缺少 token", func(t *testing.T) {
		base.UpdateCfg(func(c *base.ServerConfig) { c.ClusterMode = true })
		api := &Api{Cluster: cluster.NewManager("node-a", session.NewSessionManager(nil), cluster.Tables{
			Nodes: dbdata.NewClusterNodeStore(dbtest.DB()), Commands: dbdata.NewClusterCommandStore(dbtest.DB()),
			Locks: dbdata.NewClusterLockStore(dbtest.DB()), Sessions: dbdata.NewClusterSessionStore(dbtest.DB()),
			Configs: dbdata.NewClusterConfigStore(dbtest.DB()), Identities: dbdata.NewClusterIdentityStore(dbtest.DB()),
		})}
		w := httptest.NewRecorder()
		api.ClusterRPCExecute(w, httptest.NewRequest(http.MethodPost, "/cluster/rpc/execute", strings.NewReader(body)))
		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})

	t.Run("token 不匹配", func(t *testing.T) {
		base.UpdateCfg(func(c *base.ServerConfig) { c.ClusterMode = true })
		api := &Api{Cluster: cluster.NewManager("node-a", session.NewSessionManager(nil), cluster.Tables{
			Nodes: dbdata.NewClusterNodeStore(dbtest.DB()), Commands: dbdata.NewClusterCommandStore(dbtest.DB()),
			Locks: dbdata.NewClusterLockStore(dbtest.DB()), Sessions: dbdata.NewClusterSessionStore(dbtest.DB()),
			Configs: dbdata.NewClusterConfigStore(dbtest.DB()), Identities: dbdata.NewClusterIdentityStore(dbtest.DB()),
		})}
		r := httptest.NewRequest(http.MethodPost, "/cluster/rpc/execute", strings.NewReader(body))
		r.Header.Set("X-Cluster-Token", "not-the-database-id")
		w := httptest.NewRecorder()
		api.ClusterRPCExecute(w, r)
		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})
}

func TestClusterSessionShowsRecordedLoginDetails(t *testing.T) {
	row := dbdata.ClusterSession{
		Token:       "token-1",
		NodeID:      "node-a",
		Username:    "old-user",
		Group:       "old-group",
		MacAddr:     "old-mac",
		ClientIp:    "10.0.0.2",
		RemoteAddr:  "remote",
		ClientType:  "old-client",
		Status:      "active",
		ConnectedAt: 100,
		Payload:     `{"username":"new-user","last_login":"2026-12-15T10:00:00Z","transport_protocol":"UDP"}`,
	}

	got := clusterSessionMap(row)
	assert.Equal(t, "node-a", got["node_id"])
	assert.Equal(t, "new-user", got["username"])
	assert.Equal(t, "2026-12-15T10:00:00Z", got["last_login"])
	assert.Equal(t, "UDP", got["transport_protocol"])
	assert.Equal(t, "token-1", got["token"])
	assert.Equal(t, true, got["is_active"])
}

func TestClusterSessionMapFallsBackToColumns(t *testing.T) {
	row := dbdata.ClusterSession{
		Token:       "token-legacy",
		NodeID:      "node-b",
		Username:    "legacy-user",
		Group:       "legacy-group",
		MacAddr:     "00:11:22:33:44:77",
		ClientIp:    "10.0.0.9",
		RemoteAddr:  "remote-legacy",
		ClientType:  "legacy-client",
		Status:      "sleeper",
		ConnectedAt: 100,
	}

	got := clusterSessionMap(row)
	assert.Equal(t, "token-legacy", got["token"])
	assert.Equal(t, "legacy-user", got["username"])
	assert.Equal(t, "legacy-group", got["group"])
	assert.Equal(t, false, got["is_active"])
	assert.Equal(t, "1970-01-01T00:01:40Z", got["last_login"])
	assert.Equal(t, "node-b", got["node_id"])
}
