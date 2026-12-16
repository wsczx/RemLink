package cluster

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/dbtest"
	"github.com/wsczx/remlink/session"
)

func TestClusterStoresAndCommand(t *testing.T) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	dbtest.SetupDB(t)
	node := &dbdata.ClusterNode{NodeID: "node-a", Name: "A", Status: "ready", LastSeen: time.Now().Unix()}
	require.NoError(t, dbdata.ClusterNodes.SaveHeartbeat(node))

	nodes, err := dbdata.ClusterNodes.Alive(time.Now().Add(-15 * time.Second).Unix())
	require.NoError(t, err)
	require.Len(t, nodes, 1)
}

func clusterTestStores() Tables {
	db := dbtest.DB()
	return Tables{
		Nodes:      dbdata.NewClusterNodeStore(db),
		Commands:   dbdata.NewClusterCommandStore(db),
		Locks:      dbdata.NewClusterLockStore(db),
		Sessions:   dbdata.NewClusterSessionStore(db),
		Configs:    dbdata.NewClusterConfigStore(db),
		Identities: dbdata.NewClusterIdentityStore(db),
	}
}

func TestSessionIndexerIgnoresAddedWithoutOnlineSession(t *testing.T) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	dbtest.SetupDB(t)

	o := NewSessionIndexer("node-a", session.NewSessionManager(nil), dbdata.NewClusterSessionStore(dbtest.DB()))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o.Start(ctx)

	o.Added("token-a")
	time.Sleep(300 * time.Millisecond)
	rows, err := dbdata.ClusterSessions.Active()
	require.NoError(t, err)
	assert.Empty(t, rows, "未建立连接时不应写入 active 会话索引")

	require.NoError(t, dbdata.ClusterSessions.Insert(&dbdata.ClusterSession{
		Token: "ghost-a", NodeID: "node-a", Username: "ghost", Status: "active", LastSeenAt: time.Now().Unix(),
	}))
	o.syncOnline()
	rows, err = dbdata.ClusterSessions.Active()
	require.NoError(t, err)
	for _, row := range rows {
		assert.NotEqual(t, "ghost-a", row.Token, "本地不存在的会话应从索引关闭")
	}
}

func TestManagerStartDisabledDoesNothing(t *testing.T) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	dbtest.SetupDB(t)

	cfg := *base.GetCfg()
	cfg.ClusterMode = false
	base.SetCfgForTest(&cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := NewManager("node-local", session.NewSessionManager(nil), clusterTestStores())
	require.NoError(t, m.Start(ctx))
	defer m.Stop()

	time.Sleep(200 * time.Millisecond)
	node, err := dbdata.ClusterNodes.Get("node_id", "node-local")
	assert.True(t, err != nil || node == nil || node.Id == 0, "未启用集群时不应注册节点")
}

type testNodeActions struct {
	restart int
	upgrade int
	name    string
	addr    string
}

func (a *testNodeActions) RestartNode(context.Context) error { a.restart++; return nil }
func (a *testNodeActions) UpgradeNode(context.Context) error { a.upgrade++; return nil }
func (a *testNodeActions) UpdateNode(nodeID, name, addr string) error {
	a.name, a.addr = name, addr
	return nil
}

func TestClusterIdentityInit(t *testing.T) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	dbtest.SetupDB(t)

	one, err := dbdata.ClusterIdentities.Token()
	require.NoError(t, err)
	require.NotEmpty(t, one)
	two, err := dbdata.ClusterIdentities.Token()
	require.NoError(t, err)
	assert.Equal(t, one, two)
}

func TestClusterIdentityRegeneratesAfterRestore(t *testing.T) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	dbtest.SetupDB(t)

	require.NoError(t, dbdata.ClusterIdentities.Insert(&dbdata.ClusterIdentity{Id: 1, Token: ""}))
	token, err := dbdata.ClusterIdentities.Token()
	require.NoError(t, err)
	assert.NotEmpty(t, token, "备份恢复后空 token 应重新生成")

	again, err := dbdata.ClusterIdentities.Token()
	require.NoError(t, err)
	assert.Equal(t, token, again)
}

func executeOperation(t *testing.T, m *Manager, req OperationRequest) error {
	t.Helper()
	_, _, err := dbdata.ClusterCommands.Create(req.RequestID, req.NodeID, req.Action, string(req.Payload), 5*time.Minute)
	require.NoError(t, err)
	return m.ExecuteOperation(context.Background(), req)
}

func TestManagerExecutesOpsActions(t *testing.T) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	dbtest.SetupDB(t)

	actions := &testNodeActions{}
	m := NewManager("node-a", session.NewSessionManager(nil), clusterTestStores())
	m.SetNodeActions(actions)

	require.NoError(t, executeOperation(t, m, OperationRequest{
		RequestID: "ops-reline", NodeID: "node-a", Action: "reline_session", Payload: []byte(`{"token":"t1"}`),
	}))
	require.NoError(t, executeOperation(t, m, OperationRequest{
		RequestID: "ops-restart", NodeID: "node-a", Action: "restart_node", Payload: []byte(`{}`),
	}))
	require.NoError(t, executeOperation(t, m, OperationRequest{
		RequestID: "ops-upgrade", NodeID: "node-a", Action: "upgrade_node", Payload: []byte(`{}`),
	}))
	require.NoError(t, executeOperation(t, m, OperationRequest{
		RequestID: "ops-update", NodeID: "node-a", Action: "update_node", Payload: []byte(`{"name":"A","admin_addr":"https://a:8800"}`),
	}))

	assert.Equal(t, 1, actions.restart)
	assert.Equal(t, 1, actions.upgrade)
	assert.Equal(t, "A", actions.name)
	assert.Equal(t, "https://a:8800", actions.addr)
}

func TestClusterCommandsRecent(t *testing.T) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	dbtest.SetupDB(t)

	_, _, err := dbdata.ClusterCommands.Create("cmd-old", "node-a", "drain_node", `{}`, time.Minute)
	require.NoError(t, err)
	time.Sleep(10 * time.Millisecond)
	_, _, err = dbdata.ClusterCommands.Create("cmd-new", "node-a", "resume_node", `{}`, time.Minute)
	require.NoError(t, err)

	rows, err := dbdata.ClusterCommands.Recent(10)
	require.NoError(t, err)
	require.Len(t, rows, 2)
	assert.Equal(t, "cmd-new", rows[0].CommandId)
	assert.Equal(t, "cmd-old", rows[1].CommandId)
}

func TestClusterSessionSnapshotAndStatus(t *testing.T) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	dbtest.SetupDB(t)

	require.NoError(t, dbdata.ClusterSessions.Insert(&dbdata.ClusterSession{
		Token: "token-snap", NodeID: "node-a", Username: "u", Status: "sleeper",
		Payload: `{"username":"u","is_active":false,"bandwidth_up":"1 KB/s"}`, LastSeenAt: time.Now().Unix(),
	}))
	rows, err := dbdata.ClusterSessions.AllStatus()
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.Equal(t, "sleeper", rows[0].Status)
	assert.Contains(t, rows[0].Payload, "bandwidth_up")
}

func TestRestartOperationMarkedDoneBeforeExec(t *testing.T) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	dbtest.SetupDB(t)

	m := NewManager("node-a", session.NewSessionManager(nil), clusterTestStores())
	m.SetNodeActions(&testNodeActions{})
	req := OperationRequest{RequestID: "restart-done", NodeID: "node-a", Action: "restart_node", Payload: []byte(`{}`)}
	require.NoError(t, executeOperation(t, m, req))

	record, err := dbdata.ClusterCommands.GetByID("restart-done")
	require.NoError(t, err)
	require.NotNil(t, record)
	assert.Equal(t, "done", record.Status)
}

func TestExecuteOperationIdempotent(t *testing.T) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	dbtest.SetupDB(t)

	actions := &testNodeActions{}
	m := NewManager("node-a", session.NewSessionManager(nil), clusterTestStores())
	m.SetNodeActions(actions)

	req := OperationRequest{
		RequestID: "op-once",
		NodeID:    "node-a",
		Action:    "restart_node",
		Payload:   []byte(`{}`),
	}
	require.NoError(t, executeOperation(t, m, req))
	require.NoError(t, executeOperation(t, m, req))
	assert.Equal(t, 1, actions.restart)

	record, err := dbdata.ClusterCommands.GetByID("op-once")
	require.NoError(t, err)
	require.NotNil(t, record)
	assert.Equal(t, "done", record.Status)
}

func TestExpiredOperationCannotBeClaimed(t *testing.T) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	dbtest.SetupDB(t)

	_, _, err := dbdata.ClusterCommands.Create("cmd-expired", "node-a", "drain_node", `{}`, -time.Minute)
	require.NoError(t, err)

	claimed, row, err := dbdata.ClusterCommands.Claim("cmd-expired")
	require.NoError(t, err)
	assert.False(t, claimed)
	require.NotNil(t, row)
	assert.Equal(t, "failed", row.Status)
	assert.Contains(t, row.Error, "超时")
}

func TestCloseStaleIncludesSleeperSessions(t *testing.T) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	dbtest.SetupDB(t)

	cutoff := time.Now().Add(-time.Minute).Unix()
	for _, status := range []string{"active", "sleeper"} {
		require.NoError(t, dbdata.ClusterSessions.Insert(&dbdata.ClusterSession{
			Token: "stale-" + status, NodeID: "node-a", Status: status, LastSeenAt: cutoff - 10,
		}))
	}
	require.NoError(t, dbdata.ClusterSessions.CloseStale("node-a", cutoff))

	rows, err := dbdata.ClusterSessions.AllStatus()
	require.NoError(t, err)
	assert.Empty(t, rows, "故障节点的活跃与休眠会话都应关闭")
}

func TestHeartbeatClosesStaleSessionsOfBothStates(t *testing.T) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	dbtest.SetupDB(t)

	cfg := *base.GetCfg()
	cfg.ClusterMode = true
	cfg.ClusterHeartbeatSec = 1
	base.SetCfgForTest(&cfg)

	now := time.Now().Unix()
	require.NoError(t, dbdata.ClusterSessions.Insert(&dbdata.ClusterSession{
		Token: "dead-active", NodeID: "dead-node", Status: "active", LastSeenAt: now - 60,
	}))
	require.NoError(t, dbdata.ClusterSessions.Insert(&dbdata.ClusterSession{
		Token: "dead-sleeper", NodeID: "dead-node", Status: "sleeper", LastSeenAt: now - 60,
	}))
	require.NoError(t, dbdata.ClusterSessions.Insert(&dbdata.ClusterSession{
		Token: "live-active", NodeID: "live-node", Status: "active", LastSeenAt: now,
	}))

	m := NewManager("node-a", session.NewSessionManager(nil), clusterTestStores())
	ctx, cancel := context.WithCancel(context.Background())
	m.heartbeat(ctx)
	cancel()
	m.Stop()

	rows, err := dbdata.ClusterSessions.AllStatus()
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.Equal(t, "live-active", rows[0].Token)
}

func TestExecuteOperationRejectsWrongNode(t *testing.T) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	dbtest.SetupDB(t)

	m := NewManager("node-a", session.NewSessionManager(nil), clusterTestStores())
	err := executeOperation(t, m, OperationRequest{
		RequestID: "op-wrong", NodeID: "node-b", Action: "drain_node",
	})
	require.Error(t, err)
}

func TestHeartbeatUsesProcessBootTime(t *testing.T) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	dbtest.SetupDB(t)

	cfg := *base.GetCfg()
	cfg.ClusterMode = true
	cfg.ClusterHeartbeatSec = 1
	base.SetCfgForTest(&cfg)

	old := time.Now().Add(-2 * time.Hour).Unix()
	require.NoError(t, dbdata.ClusterNodes.Save(&dbdata.ClusterNode{
		NodeID: "node-a", Name: "A", AdminAddr: "https://a", Status: "ready", LastSeen: time.Now().Unix(), BootTime: old,
	}))

	m := NewManager("node-a", session.NewSessionManager(nil), clusterTestStores())
	ctx, cancel := context.WithCancel(context.Background())
	m.heartbeat(ctx)
	cancel()
	m.Stop()

	row, err := dbdata.ClusterNodes.Get("node_id", "node-a")
	require.NoError(t, err)
	require.NotNil(t, row)
	assert.Equal(t, m.bootTime, row.BootTime)
	assert.Greater(t, row.BootTime, old)
}

func TestHeartbeatDoesNotOverwriteNodeMetadata(t *testing.T) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	dbtest.SetupDB(t)

	cfg := *base.GetCfg()
	cfg.ClusterMode = true
	cfg.ClusterHeartbeatSec = 1
	base.SetCfgForTest(&cfg)

	require.NoError(t, dbdata.ClusterNodes.SaveHeartbeat(&dbdata.ClusterNode{
		NodeID: "node-a", Name: "原名", AdminAddr: "https://old", Status: "ready", LastSeen: time.Now().Unix(),
	}))
	m := NewManager("node-a", session.NewSessionManager(nil), clusterTestStores())
	ctx, cancel := context.WithCancel(context.Background())
	m.heartbeat(ctx)
	cancel()
	m.Stop()

	row, err := dbdata.ClusterNodes.Get("node_id", "node-a")
	require.NoError(t, err)
	require.NotNil(t, row)
	assert.Equal(t, "原名", row.Name)
	assert.Equal(t, "https://old", row.AdminAddr)
}

func TestExecuteOperationRejectsForeignOrMismatchedCommand(t *testing.T) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	dbtest.SetupDB(t)

	_, _, err := dbdata.ClusterCommands.Create("foreign-op", "node-a", "kick_user", `{"username":"victim"}`, 5*time.Minute)
	require.NoError(t, err)

	actions := &testNodeActions{}
	m := NewManager("node-b", session.NewSessionManager(nil), clusterTestStores())
	m.SetNodeActions(actions)

	err = m.ExecuteOperation(context.Background(), OperationRequest{
		RequestID: "foreign-op", NodeID: "node-b", Action: "kick_user", Payload: []byte(`{"username":"victim"}`),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "目标节点不匹配")

	err = m.ExecuteOperation(context.Background(), OperationRequest{
		RequestID: "foreign-op", NodeID: "node-a", Action: "kick_user", Payload: []byte(`{"username":"victim"}`),
	})
	require.Error(t, err)
	assert.Equal(t, 0, actions.restart)

	_, _, err = dbdata.ClusterCommands.Create("mismatch-op", "node-b", "kick_user", `{"username":"victim"}`, 5*time.Minute)
	require.NoError(t, err)
	err = m.ExecuteOperation(context.Background(), OperationRequest{
		RequestID: "mismatch-op", NodeID: "node-b", Action: "restart_node", Payload: []byte(`{}`),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "操作类型与记录不一致")
	assert.Equal(t, 0, actions.restart)
}

func TestCommandStateTransitions(t *testing.T) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	dbtest.SetupDB(t)

	_, _, err := dbdata.ClusterCommands.Create("state-op", "node-a", "drain_node", `{}`, 5*time.Minute)
	require.NoError(t, err)

	require.NoError(t, dbdata.ClusterCommands.Reject("state-op", "dispatch failed"))
	row, err := dbdata.ClusterCommands.GetByID("state-op")
	require.NoError(t, err)
	require.Equal(t, "failed", row.Status)

	claimed, _, err := dbdata.ClusterCommands.Claim("state-op")
	require.NoError(t, err)
	assert.False(t, claimed)
	require.NoError(t, dbdata.ClusterCommands.Complete("state-op"))
	row, err = dbdata.ClusterCommands.GetByID("state-op")
	require.NoError(t, err)
	assert.Equal(t, "failed", row.Status, "终态不应被覆盖")

	_, _, err = dbdata.ClusterCommands.Create("done-op", "node-a", "drain_node", `{}`, 5*time.Minute)
	require.NoError(t, err)
	claimed, _, err = dbdata.ClusterCommands.Claim("done-op")
	require.NoError(t, err)
	require.True(t, claimed)
	require.NoError(t, dbdata.ClusterCommands.Complete("done-op"))
	require.NoError(t, dbdata.ClusterCommands.Fail("done-op", "late failure"))
	row, err = dbdata.ClusterCommands.GetByID("done-op")
	require.NoError(t, err)
	assert.Equal(t, "done", row.Status, "done 终态不应被覆盖")
}

func TestCommandExecutingTransitions(t *testing.T) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	dbtest.SetupDB(t)

	_, _, err := dbdata.ClusterCommands.Create("exec-fail", "node-a", "restart_node", `{}`, 5*time.Minute)
	require.NoError(t, err)
	claimed, _, err := dbdata.ClusterCommands.Claim("exec-fail")
	require.NoError(t, err)
	require.True(t, claimed)
	require.NoError(t, dbdata.ClusterCommands.Start("exec-fail"))
	require.NoError(t, dbdata.ClusterCommands.Fail("exec-fail", "restart failed"))
	row, err := dbdata.ClusterCommands.GetByID("exec-fail")
	require.NoError(t, err)
	require.Equal(t, "failed", row.Status)
	assert.Equal(t, "restart failed", row.Error)

	_, _, err = dbdata.ClusterCommands.Create("exec-recover", "node-a", "upgrade_node", `{}`, 5*time.Minute)
	require.NoError(t, err)
	claimed, _, err = dbdata.ClusterCommands.Claim("exec-recover")
	require.NoError(t, err)
	require.True(t, claimed)
	require.NoError(t, dbdata.ClusterCommands.Start("exec-recover"))
	require.NoError(t, dbdata.ClusterCommands.Recover("node-a"))
	row, err = dbdata.ClusterCommands.GetByID("exec-recover")
	require.NoError(t, err)
	require.Equal(t, "done", row.Status)
}

func TestRecoverFailsInterruptedNonProcessCommands(t *testing.T) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	dbtest.SetupDB(t)

	_, _, err := dbdata.ClusterCommands.Create("interrupted-kick", "node-a", "kick_user", `{"username":"victim"}`, 5*time.Minute)
	require.NoError(t, err)
	claimed, _, err := dbdata.ClusterCommands.Claim("interrupted-kick")
	require.NoError(t, err)
	require.True(t, claimed)
	require.NoError(t, dbdata.ClusterCommands.Start("interrupted-kick"))
	require.NoError(t, dbdata.ClusterCommands.Recover("node-a"))

	row, err := dbdata.ClusterCommands.GetByID("interrupted-kick")
	require.NoError(t, err)
	require.Equal(t, "failed", row.Status)
	assert.Equal(t, "进程重启导致操作中断", row.Error)
}
