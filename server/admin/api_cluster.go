package admin

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"strings"
	"time"

	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/cluster"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/utils"
)

type clusterCommandReq struct {
	Node      string `json:"node"`
	Token     string `json:"token"`
	Username  string `json:"username"`
	IP        string `json:"ip"`
	Name      string `json:"name"`
	AdminAddr string `json:"admin_addr"`
}

func (a *Api) nodeAvailable(nodeID string) bool {
	if a == nil || a.Cluster == nil || strings.TrimSpace(nodeID) == "" {
		return false
	}
	if strings.EqualFold(nodeID, a.selfNodeID()) {
		return true
	}
	if !a.clusterEnabled() {
		return false
	}
	identity := a.Cluster.DatabaseID()
	nodes, err := a.DB.ClusterNodes.Alive(time.Now().Add(-15 * time.Second).Unix())
	if err != nil {
		return false
	}
	for _, n := range nodes {
		if n.NodeID == nodeID && (identity == "" || n.DatabaseID == identity) {
			return true
		}
	}
	return false
}

func (a *Api) ClusterStatus(w http.ResponseWriter, r *http.Request) {
	cfg := base.GetCfg()
	nodeID := ""
	if a != nil && a.Cluster != nil && cfg.ClusterMode {
		nodeID = a.Cluster.NodeID()
	}
	RespSuccess(w, map[string]any{
		"enabled": cfg.ClusterMode,
		"node_id": nodeID,
		"db_type": cfg.DbType,
	})
}

func (a *Api) clusterEnabled() bool {
	return a != nil && a.Cluster != nil && a.Cluster.Enabled()
}

func (a *Api) ClusterNodesHandler(w http.ResponseWriter, r *http.Request) {
	if !a.clusterEnabled() {
		RespSuccess(w, map[string]any{"datas": []map[string]any{}})
		return
	}
	nodes, err := a.DB.ClusterNodes.Find(0, 0)
	if err != nil && !utils.CheckErrNotFound(err) {
		RespError(w, RespInternalErr, err)
		return
	}
	cutoff := time.Now().Add(-15 * time.Second).Unix()
	identity := a.Cluster.DatabaseID()

	sessions, _ := a.DB.ClusterSessions.AllStatus()
	sessionCount := map[string]int{}
	activeCount := map[string]int{}
	for _, row := range sessions {
		sessionCount[row.NodeID]++
		if row.Status == "active" {
			activeCount[row.NodeID]++
		}
	}
	locks, _ := a.DB.ClusterLocks.Active()
	lockCount := map[string]int{}
	for _, row := range locks {
		lockCount[row.NodeID]++
	}
	cpuByNode := groupStatsByNode(recentStats(a, "cpu", "all"))
	memByNode := groupStatsByNode(recentStats(a, "mem", "all"))
	networkByNode := groupStatsByNode(recentStats(a, "network", "all"))

	out := make([]map[string]any, 0, len(nodes))
	for _, n := range nodes {
		online := n.LastSeen >= cutoff
		identityMatch := identity == "" || n.DatabaseID == "" || n.DatabaseID == identity
		reachable := online && identityMatch
		status := n.Status
		if !online {
			status = "offline"
		}
		uptime := int64(0)
		if n.BootTime > 0 {
			uptime = time.Now().Unix() - n.BootTime
		}
		row := map[string]any{
			"node_id":        n.NodeID,
			"name":           n.Name,
			"admin_addr":     n.AdminAddr,
			"version":        n.Version,
			"status":         status,
			"online":         online,
			"reachable":      reachable,
			"needs_restart":  n.NeedsRestart,
			"config_version": n.ConfigVersion,
			"config_hash":    n.ConfigHash,
			"last_seen":      n.LastSeen,
			"boot_time":      n.BootTime,
			"uptime":         uptime,
			"identity_match": identityMatch,
			"is_self":        n.NodeID == a.Cluster.NodeID(),
			"sessions_count": sessionCount[n.NodeID],
			"concurrency":    map[string]int{"current": activeCount[n.NodeID], "max": 0},
			"locks_count":    lockCount[n.NodeID],
			"health": map[string]any{
				"cpu": lastStatFloatFrom(cpuByNode[n.NodeID]),
				"mem": lastStatFloatFrom(memByNode[n.NodeID]),
			},
			"throughput": map[string]any{
				"up":   lastStatUintFrom(networkByNode[n.NodeID], true),
				"down": lastStatUintFrom(networkByNode[n.NodeID], false),
			},
		}
		out = append(out, row)
	}
	RespSuccess(w, map[string]any{"datas": out})
}

func recentStats(a *Api, action, nodeID string) []any {
	if a == nil {
		return nil
	}
	rows, err := a.DB.Stats.GetData(action, "1h", nodeID)
	if err != nil {
		return nil
	}
	return rows
}

func groupStatsByNode(rows []any) map[string][]any {
	out := make(map[string][]any)
	for _, row := range rows {
		id := ""
		switch v := row.(type) {
		case dbdata.StatsOnline:
			id = v.NodeID
		case dbdata.StatsNetwork:
			id = v.NodeID
		case dbdata.StatsCpu:
			id = v.NodeID
		case dbdata.StatsMem:
			id = v.NodeID
		}
		out[id] = append(out[id], row)
	}
	return out
}

func lastStatFloatFrom(rows []any) float64 {
	for i := len(rows) - 1; i >= 0; i-- {
		switch row := rows[i].(type) {
		case dbdata.StatsCpu:
			if row.Percent > 0 {
				return row.Percent
			}
		case dbdata.StatsMem:
			if row.Percent > 0 {
				return row.Percent
			}
		}
	}
	return 0
}

func lastStatUintFrom(rows []any, up bool) uint64 {
	for i := len(rows) - 1; i >= 0; i-- {
		if row, ok := rows[i].(dbdata.StatsNetwork); ok {
			if up && row.Up > 0 {
				return row.Up
			}
			if !up && row.Down > 0 {
				return row.Down
			}
		}
	}
	return 0
}

func (a *Api) ClusterOverview(w http.ResponseWriter, r *http.Request) {
	if !a.clusterEnabled() {
		RespSuccess(w, map[string]any{"node_count": 0, "session_count": 0, "revision": 0, "config_hash": ""})
		return
	}
	nodes, _ := a.DB.ClusterNodes.Alive(time.Now().Add(-15 * time.Second).Unix())
	sessions, _ := a.DB.ClusterSessions.AllStatus()
	revision, hash, _ := a.DB.ClusterConfigs.Version()
	RespSuccess(w, map[string]any{
		"node_count":    len(nodes),
		"session_count": len(sessions),
		"revision":      revision,
		"config_hash":   hash,
	})
}

// 处理节点间 RPC，实际操作由目标节点本地执行
func (a *Api) ClusterRPCExecute(w http.ResponseWriter, r *http.Request) {
	if !a.clusterEnabled() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if !validInternalClusterToken(r, a) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var req cluster.OperationRequest
	if err := readJSON(w, r, 64*1024, &req); err != nil {
		return
	}
	if strings.TrimSpace(req.NodeID) == "" || req.NodeID != a.Cluster.NodeID() {
		RespError(w, RespParamErr, "目标节点不匹配")
		return
	}
	if err := a.Cluster.ExecuteOperation(r.Context(), req); err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	RespSuccess(w, cluster.OperationResponse{RequestID: req.RequestID, Status: "done"})
}

func (a *Api) dispatchNodeOperation(w http.ResponseWriter, r *http.Request, req clusterCommandReq, typ string) {
	a.dispatchOperation(w, r, req.Node, typ, req)
}

func (a *Api) runClusterOperation(r *http.Request, nodeID, action string, body []byte, audit bool) (string, error) {
	requestID := utils.RandomHex(16)
	if _, _, err := a.DB.ClusterCommands.Create(requestID, nodeID, action, string(body), 5*time.Minute); err != nil {
		return requestID, err
	}
	if audit {
		a.DB.AdminLogs.AdminLog("集群管理", action, "目标节点: "+nodeID, r.RemoteAddr)
	}
	req := cluster.OperationRequest{RequestID: requestID, NodeID: nodeID, Action: action, Payload: body}
	processAction := action == "restart_node" || action == "upgrade_node"
	var err error
	if strings.EqualFold(nodeID, a.Cluster.NodeID()) {
		if processAction {
			// 进程会被 Exec 替换，先写完成状态再异步执行
			base.SafeGo(func() {
				_ = a.Cluster.ExecuteOperation(context.Background(), req)
			})
		} else {
			err = a.Cluster.ExecuteOperation(r.Context(), req)
		}
	} else {
		node, getErr := a.DB.ClusterNodes.Get("node_id", nodeID)
		if getErr != nil || node == nil || strings.TrimSpace(node.AdminAddr) == "" {
			err = errors.New("节点管理地址不可用")
		} else {
			err = cluster.NewOperationClient(a.Cluster.DatabaseID()).Execute(r.Context(), node.AdminAddr, req)
		}
		if err != nil && processAction {
			if record, checkErr := a.DB.ClusterCommands.GetByID(requestID); checkErr == nil &&
				record != nil && record.Status == "done" {
				err = nil
			}
		}
	}
	if err != nil {
		_ = a.DB.ClusterCommands.Reject(requestID, err.Error())
	}
	return requestID, err
}

// 派发浏览器运维动作，cluster_command 作为操作记录和幂等依据
func (a *Api) dispatchOperation(w http.ResponseWriter, r *http.Request, nodeID, action string, payload any) {
	if !a.nodeAvailable(nodeID) {
		RespError(w, RespParamErr, "目标节点不可达")
		return
	}
	body, err := json.Marshal(payload)
	if err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	requestID, err := a.runClusterOperation(r, nodeID, action, body, true)
	if err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	RespSuccess(w, map[string]string{"request_id": requestID})
}

func (a *Api) dispatchOperationAll(w http.ResponseWriter, r *http.Request, action string, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	var failed []string
	processAction := action == "restart_node" || action == "upgrade_node"
	for _, nodeID := range a.onlineNodeIDs() {
		if _, err := a.runClusterOperation(r, nodeID, action, body, false); err != nil {
			failed = append(failed, nodeID+": "+err.Error())
			continue
		}
		if processAction {
			if err := a.waitNodeReady(nodeID, 120*time.Second); err != nil {
				failed = append(failed, nodeID+": "+err.Error())
			}
		}
	}
	if len(failed) > 0 {
		RespError(w, RespInternalErr, strings.Join(failed, "; "))
		return
	}
	RespSuccess(w, map[string]any{"message": action + " executed"})
}

func (a *Api) waitNodeReady(nodeID string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		node, err := a.DB.ClusterNodes.Get("node_id", nodeID)
		if err == nil && node != nil && node.Status == "ready" && node.LastSeen >= time.Now().Add(-15*time.Second).Unix() {
			return nil
		}
		time.Sleep(time.Second)
	}
	return errors.New("节点重启后未恢复 ready")
}

func (a *Api) onlineNodeIDs() []string {
	nodes, err := a.DB.ClusterNodes.Alive(time.Now().Add(-15 * time.Second).Unix())
	if err != nil {
		return nil
	}
	identity := ""
	if a != nil && a.Cluster != nil {
		identity = a.Cluster.DatabaseID()
	}
	ids := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if identity == "" || n.DatabaseID == identity {
			ids = append(ids, n.NodeID)
		}
	}
	return ids
}

func (a *Api) ClusterSessionKick(w http.ResponseWriter, r *http.Request) {
	var req clusterCommandReq
	if err := readJSON(w, r, 64*1024, &req); err != nil {
		return
	}
	if strings.TrimSpace(req.Token) == "" {
		RespError(w, RespParamErr, "缺少 token")
		return
	}
	a.dispatchNodeOperation(w, r, req, "kick_session")
}

func (a *Api) ClusterUserKick(w http.ResponseWriter, r *http.Request) {
	var req clusterCommandReq
	if err := readJSON(w, r, 64*1024, &req); err != nil {
		return
	}
	if strings.TrimSpace(req.Username) == "" {
		RespError(w, RespParamErr, "缺少 username")
		return
	}
	a.dispatchNodeOperation(w, r, req, "kick_user")
}

func (a *Api) ClusterNodeDrain(w http.ResponseWriter, r *http.Request) {
	var req clusterCommandReq
	if err := readJSON(w, r, 64*1024, &req); err != nil {
		return
	}
	a.dispatchNodeOperation(w, r, req, "drain_node")
}

func (a *Api) ClusterNodeResume(w http.ResponseWriter, r *http.Request) {
	var req clusterCommandReq
	if err := readJSON(w, r, 64*1024, &req); err != nil {
		return
	}
	a.dispatchNodeOperation(w, r, req, "resume_node")
}

func (a *Api) ClusterConfigRevision(w http.ResponseWriter, r *http.Request) {
	rev, err := a.DB.ConfigRevisions.Latest()
	if err != nil || rev == nil {
		RespSuccess(w, map[string]any{"revision": 0})
		return
	}
	RespSuccess(w, rev)
}

func (a *Api) ClusterSessionReline(w http.ResponseWriter, r *http.Request) {
	var req clusterCommandReq
	if err := readJSON(w, r, 64*1024, &req); err != nil {
		return
	}
	if strings.TrimSpace(req.Token) == "" {
		RespError(w, RespParamErr, "缺少 token")
		return
	}
	a.dispatchNodeOperation(w, r, req, "reline_session")
}

func (a *Api) ClusterUnlock(w http.ResponseWriter, r *http.Request) {
	var req clusterCommandReq
	if err := readJSON(w, r, 64*1024, &req); err != nil {
		return
	}
	if req.Username == "" && req.IP == "" {
		RespError(w, RespParamErr, "缺少 username 或 ip")
		return
	}
	typ := "unlock_user"
	if req.Username == "" {
		typ = "unlock_ip"
	} else if strings.TrimSpace(req.IP) != "" {
		typ = "unlock_user_ip"
	}
	a.dispatchNodeOperation(w, r, req, typ)
}

func (a *Api) ClusterCommandsHandler(w http.ResponseWriter, r *http.Request) {
	if !a.clusterEnabled() {
		RespSuccess(w, map[string]any{"datas": []dbdata.ClusterCommand{}})
		return
	}
	rows, err := a.DB.ClusterCommands.Recent(100)
	if err != nil && !utils.CheckErrNotFound(err) {
		RespError(w, RespInternalErr, err)
		return
	}
	if rows == nil {
		rows = []dbdata.ClusterCommand{}
	}
	RespSuccess(w, map[string]any{"datas": rows})
}

func (a *Api) ClusterNodeUpdate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Node      string `json:"node"`
		NodeID    string `json:"node_id"`
		Name      string `json:"name"`
		AdminAddr string `json:"admin_addr"`
	}
	if err := readJSON(w, r, 64*1024, &req); err != nil {
		return
	}
	a.dispatchOperation(w, r, req.Node, "update_node", req)
}

func (a *Api) ClusterRestart(w http.ResponseWriter, r *http.Request) {
	var req clusterCommandReq
	if err := readJSON(w, r, 64*1024, &req); err != nil {
		return
	}
	a.dispatchNodeOperation(w, r, req, "restart_node")
}

func (a *Api) ClusterRestartAll(w http.ResponseWriter, r *http.Request) {
	a.dispatchOperationAll(w, r, "restart_node", map[string]any{})
}

func (a *Api) ClusterUpgrade(w http.ResponseWriter, r *http.Request) {
	var req clusterCommandReq
	if err := readJSON(w, r, 64*1024, &req); err != nil {
		return
	}
	a.dispatchNodeOperation(w, r, req, "upgrade_node")
}

func (a *Api) ClusterUpgradeAll(w http.ResponseWriter, r *http.Request) {
	a.dispatchOperationAll(w, r, "upgrade_node", map[string]any{})
}

type operationNodeBlock struct {
	NodeID    string           `json:"node_id"`
	Name      string           `json:"name"`
	IsSelf    bool             `json:"is_self"`
	Reachable bool             `json:"reachable"`
	Sessions  []map[string]any `json:"sessions"`
	Locks     []map[string]any `json:"locks"`
}

func (a *Api) operationNodes() []operationNodeBlock {
	selfID := ""
	if a != nil && a.Cluster != nil {
		selfID = a.Cluster.NodeID()
	}
	selfName := "本节点"
	cutoff := time.Now().Add(-15 * time.Second).Unix()
	var nodes []dbdata.ClusterNode
	if a != nil && a.clusterEnabled() {
		rows, err := a.DB.ClusterNodes.Alive(0)
		if err == nil {
			nodes = rows
		}
	}
	identity := ""
	if a != nil && a.Cluster != nil {
		identity = a.Cluster.DatabaseID()
	}
	selfRow := dbdata.ClusterNode{}
	peers := make([]dbdata.ClusterNode, 0, len(nodes))
	for _, node := range nodes {
		if node.NodeID == selfID {
			selfRow = node
			continue
		}
		peers = append(peers, node)
	}
	if strings.TrimSpace(selfRow.Name) != "" {
		selfName = selfRow.Name
	}
	blocks := []operationNodeBlock{{
		NodeID: selfID, Name: selfName,
		IsSelf: true, Reachable: true,
		Sessions: []map[string]any{}, Locks: []map[string]any{},
	}}
	for _, node := range peers {
		name := node.Name
		if strings.TrimSpace(name) == "" {
			name = node.NodeID
		}
		identityMatch := identity == "" || node.DatabaseID == "" || node.DatabaseID == identity
		reachable := node.LastSeen >= cutoff && identityMatch
		blocks = append(blocks, operationNodeBlock{
			NodeID: node.NodeID, Name: name,
			IsSelf: false, Reachable: reachable,
			Sessions: []map[string]any{}, Locks: []map[string]any{},
		})
	}
	return blocks
}

func clusterSessionMap(row dbdata.ClusterSession) map[string]any {
	dst := map[string]any{}
	if row.Payload != "" {
		var snap map[string]any
		if json.Unmarshal([]byte(row.Payload), &snap) == nil {
			maps.Copy(dst, snap)
		}
	}
	fallback := map[string]any{
		"username": row.Username, "group": row.Group,
		"mac_addr": row.MacAddr, "ip": row.ClientIp,
		"remote_addr": row.RemoteAddr, "client": row.ClientType,
		"last_login": time.Unix(row.ConnectedAt, 0).UTC().Format(time.RFC3339),
	}
	for k, v := range fallback {
		if _, ok := dst[k]; !ok {
			dst[k] = v
		}
	}
	if raw, ok := dst["last_login"].(string); ok {
		if parsed, err := time.Parse(time.RFC3339, raw); err == nil {
			dst["last_login"] = parsed.UTC().Format(time.RFC3339)
		}
	}
	dst["token"] = row.Token
	dst["node_id"] = row.NodeID
	dst["is_active"] = row.Status == "active"
	return dst
}

func (a *Api) nodeBlock(blocks *[]operationNodeBlock, byNode map[string]int, nodeID string) int {
	if i, ok := byNode[nodeID]; ok {
		return i
	}
	*blocks = append(*blocks, operationNodeBlock{
		NodeID: nodeID, Name: nodeID, IsSelf: nodeID == a.selfNodeID(),
		Reachable: true, Sessions: []map[string]any{}, Locks: []map[string]any{},
	})
	i := len(*blocks) - 1
	byNode[nodeID] = i
	return i
}

func (a *Api) nodeBlockIndex(blocks []operationNodeBlock) map[string]int {
	byNode := make(map[string]int, len(blocks))
	for i := range blocks {
		byNode[blocks[i].NodeID] = i
	}
	return byNode
}

func (a *Api) ClusterSessionsHandler(w http.ResponseWriter, r *http.Request) {
	blocks := a.operationNodes()
	byNode := a.nodeBlockIndex(blocks)
	add := func(nodeID string, row map[string]any) {
		i := a.nodeBlock(&blocks, byNode, nodeID)
		blocks[i].Sessions = append(blocks[i].Sessions, row)
	}
	if a.clusterEnabled() {
		rows, err := a.DB.ClusterSessions.AllStatus()
		if err == nil {
			for _, row := range rows {
				add(row.NodeID, clusterSessionMap(row))
			}
		}
	} else if a != nil && a.SessionManager != nil {
		for _, online := range a.SessionManager.ListOnline("", "", true) {
			payload, _ := json.Marshal(online)
			var row map[string]any
			_ = json.Unmarshal(payload, &row)
			row["is_active"] = online.IsActive
			add(a.selfNodeID(), row)
		}
	}
	RespSuccess(w, blocks)
}

func (a *Api) selfNodeID() string {
	if a != nil && a.Cluster != nil {
		return a.Cluster.NodeID()
	}
	return ""
}

func clusterLockMap(row dbdata.ClusterLock) map[string]any {
	state := map[string]any{
		"locked":      row.Locked,
		"attempts":    row.Attempts,
		"lock_time":   row.LockTime * 1000,
		"lastAttempt": row.LastAttempt * 1000,
	}
	description := row.Description
	if description == "" {
		switch row.Kind {
		case "ip":
			description = "全局IP锁定"
		case "user_ip":
			description = "单用户IP锁定"
		default:
			description = "全局用户锁定"
		}
	}
	return map[string]any{
		"description": description,
		"username":    row.Username,
		"nickname":    row.Nickname,
		"ip":          row.IP,
		"node_id":     row.NodeID,
		"state":       state,
	}
}

func (a *Api) ClusterLocksHandler(w http.ResponseWriter, r *http.Request) {
	blocks := a.operationNodes()
	byNode := a.nodeBlockIndex(blocks)
	add := func(nodeID string, row map[string]any) {
		i := a.nodeBlock(&blocks, byNode, nodeID)
		blocks[i].Locks = append(blocks[i].Locks, row)
	}
	if a.clusterEnabled() {
		rows, err := a.DB.ClusterLocks.Active()
		if err == nil {
			names := make([]string, 0, len(rows))
			for _, row := range rows {
				names = append(names, row.Username)
			}
			nickMap := a.DB.Users.NicknameMap(names)
			for _, row := range rows {
				m := clusterLockMap(row)
				if row.Nickname == "" {
					m["nickname"] = nickMap[row.Username]
				}
				add(row.NodeID, m)
			}
		}
	} else if a != nil && a.LockManager != nil {
		infos := a.LockManager.Info()
		names := make([]string, 0, len(infos))
		for _, info := range infos {
			names = append(names, info.Username)
		}
		nickMap := a.DB.Users.NicknameMap(names)
		for _, info := range infos {
			if info.State == nil {
				continue
			}
			last := int64(0)
			if !info.State.LastAttempt.IsZero() {
				last = info.State.LastAttempt.UnixMilli()
			}
			lockUntil := int64(0)
			if !info.State.LockTime.IsZero() {
				lockUntil = info.State.LockTime.UnixMilli()
			}
			add(a.selfNodeID(), map[string]any{
				"description": info.Description,
				"username":    info.Username,
				"nickname":    nickMap[info.Username],
				"ip":          info.IP,
				"state": map[string]any{
					"locked": info.State.Locked, "attempts": info.State.FailureCount,
					"lock_time": lockUntil, "lastAttempt": last,
				},
			})
		}
	}
	RespSuccess(w, blocks)
}

func (a *Api) ClusterStats(w http.ResponseWriter, r *http.Request) {
	a.statsInfoList(w, r)
}
