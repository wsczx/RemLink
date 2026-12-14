package admin

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
)

var clusterWSUpgrader = websocket.Upgrader{
	ReadBufferSize: 1024, WriteBufferSize: 4096,
	CheckOrigin: func(r *http.Request) bool { return adminSameOrigin(r) },
}

func clusterTLSConfig() *tls.Config {
	return &tls.Config{InsecureSkipVerify: base.GetCfg().ClusterTLSInsecure}
}

var clusterWSDialer = websocket.Dialer{
	HandshakeTimeout: 10 * time.Second,
}

func clusterWSScheme(adminAddr string) string {
	if after, ok := strings.CutPrefix(adminAddr, "https://"); ok {
		return "wss://" + after
	}
	if after, ok := strings.CutPrefix(adminAddr, "http://"); ok {
		return "ws://" + after
	}
	return adminAddr
}

func (a *Api) ClusterSyslogHistory(w http.ResponseWriter, r *http.Request) {
	if !validInternalClusterToken(r, a) && !adminSameOrigin(r) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	nodeID := strings.TrimSpace(r.FormValue("node"))
	if !a.clusterEnabled() || nodeID == "" {
		a.SyslogHistoryList(w, r)
		return
	}
	if strings.EqualFold(nodeID, a.Cluster.NodeID()) {
		a.SyslogHistoryList(w, r)
		return
	}
	node, err := dbdata.ClusterNodes.Get("node_id", nodeID)
	if err != nil || node == nil || strings.TrimSpace(node.AdminAddr) == "" {
		RespError(w, RespParamErr, "目标节点不可达")
		return
	}
	if identity := a.Cluster.DatabaseID(); identity != "" && node.DatabaseID != identity {
		RespError(w, RespParamErr, "目标节点身份不一致")
		return
	}
	target := strings.TrimRight(node.AdminAddr, "/") + "/cluster/syslog/history?" + r.URL.RawQuery
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	req.Header.Set("X-Cluster-Token", a.Cluster.DatabaseID())
	resp, err := (&http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: clusterTLSConfig(),
		},
	}).Do(req)
	if err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
}

func validInternalClusterToken(r *http.Request, a *Api) bool {
	if a == nil || a.Cluster == nil || !a.clusterEnabled() {
		return false
	}
	token := strings.TrimSpace(r.Header.Get("X-Cluster-Token"))
	local := a.Cluster.DatabaseID()
	return token != "" && local != "" && token == local
}

func (a *Api) ClusterNodeOptions(w http.ResponseWriter, r *http.Request) {
	if !a.clusterEnabled() {
		RespSuccess(w, map[string]any{"datas": []map[string]any{}})
		return
	}
	nodes, err := dbdata.ClusterNodes.Alive(time.Now().Add(-15 * time.Second).Unix())
	if err != nil {
		nodes = []dbdata.ClusterNode{}
	}
	rows := make([]map[string]any, 0, len(nodes)+1)
	rows = append(rows, map[string]any{
		"node_id": a.Cluster.NodeID(),
		"name":    "本机",
	})
	for _, node := range nodes {
		if node.NodeID == a.Cluster.NodeID() {
			continue
		}
		rows = append(rows, map[string]any{
			"node_id": node.NodeID,
			"name":    node.Name,
		})
	}
	RespSuccess(w, map[string]any{"datas": rows})
}

func (a *Api) ClusterSyslogWS(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.FormValue("node"))
	if nodeID == "" || strings.EqualFold(nodeID, a.selfNodeID()) {
		if a.LocalSyslogWS != nil {
			a.LocalSyslogWS.ServeHTTP(w, r)
			return
		}
		http.Error(w, "syslog websocket 未初始化", http.StatusServiceUnavailable)
		return
	}
	if !a.clusterEnabled() {
		http.Error(w, "集群模式未启用", http.StatusServiceUnavailable)
		return
	}
	node, err := dbdata.ClusterNodes.Get("node_id", nodeID)
	if err != nil || node == nil || strings.TrimSpace(node.AdminAddr) == "" {
		http.Error(w, "目标节点不可达", http.StatusBadRequest)
		return
	}
	upgrader := clusterWSUpgrader
	if validInternalClusterToken(r, a) {
		upgrader.CheckOrigin = func(*http.Request) bool { return true }
	}
	clientConn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer clientConn.Close()

	remoteURL := clusterWSScheme(strings.TrimRight(node.AdminAddr, "/")) + "/cluster/syslog/ws"
	header := http.Header{}
	header.Set("X-Cluster-Token", a.Cluster.DatabaseID())
	dialer := clusterWSDialer
	dialer.TLSClientConfig = clusterTLSConfig()
	remoteConn, _, err := dialer.Dial(remoteURL, header)
	if err != nil {
		_ = clientConn.WriteMessage(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseInternalServerErr, "连接目标节点失败"))
		return
	}
	defer remoteConn.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			mt, data, err := remoteConn.ReadMessage()
			if err != nil {
				clientConn.Close()
				return
			}
			if err := clientConn.WriteMessage(mt, data); err != nil {
				return
			}
		}
	}()
	for {
		mt, data, err := clientConn.ReadMessage()
		if err != nil {
			break
		}
		if err := remoteConn.WriteMessage(mt, data); err != nil {
			break
		}
	}
	<-done
}
