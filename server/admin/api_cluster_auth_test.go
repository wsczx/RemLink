package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/cluster"
	"github.com/wsczx/remlink/dbtest"
	"github.com/wsczx/remlink/session"
)

func TestClusterRPCExecuteRejectsUnauthorized(t *testing.T) {
	dbtest.SetupDB(t)
	body := `{"request_id":"r1","node_id":"node-a","action":"drain_node","payload":{}}`

	t.Run("集群未启用", func(t *testing.T) {
		base.UpdateCfg(func(c *base.ServerConfig) { c.ClusterMode = false })
		api := &Api{Cluster: cluster.NewManager("node-a", session.NewSessionManager(nil))}
		w := httptest.NewRecorder()
		api.ClusterRPCExecute(w, httptest.NewRequest(http.MethodPost, "/cluster/rpc/execute", strings.NewReader(body)))
		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	})

	t.Run("缺少 token", func(t *testing.T) {
		base.UpdateCfg(func(c *base.ServerConfig) { c.ClusterMode = true })
		api := &Api{Cluster: cluster.NewManager("node-a", session.NewSessionManager(nil))}
		w := httptest.NewRecorder()
		api.ClusterRPCExecute(w, httptest.NewRequest(http.MethodPost, "/cluster/rpc/execute", strings.NewReader(body)))
		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})

	t.Run("token 不匹配", func(t *testing.T) {
		base.UpdateCfg(func(c *base.ServerConfig) { c.ClusterMode = true })
		api := &Api{Cluster: cluster.NewManager("node-a", session.NewSessionManager(nil))}
		r := httptest.NewRequest(http.MethodPost, "/cluster/rpc/execute", strings.NewReader(body))
		r.Header.Set("X-Cluster-Token", "not-the-database-id")
		w := httptest.NewRecorder()
		api.ClusterRPCExecute(w, r)
		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})
}
