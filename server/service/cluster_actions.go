package service

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"

	"github.com/vishvananda/netlink"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/cluster"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/session"
)

type ClusterActions struct {
	mu           sync.Mutex
	restarting   bool
	sessions     *session.SessionManager
	upgrader     *base.Upgrader
	nodeID       string
	manager      *cluster.Manager
	db           *dbdata.DB
	clusterNodes *dbdata.ClusterNodes
}

func NewClusterActions(db *dbdata.DB, sessions *session.SessionManager, upgrader *base.Upgrader, nodeID string, manager *cluster.Manager, nodes *dbdata.ClusterNodes) *ClusterActions {
	if nodes == nil {
		base.Fail("cluster node store unbound")
	}
	return &ClusterActions{
		db:       db,
		sessions: sessions,
		upgrader: upgrader,
		nodeID:   nodeID,
		manager:  manager, clusterNodes: nodes,
	}
}

func (a *ClusterActions) RestartNode(context.Context) error {
	a.mu.Lock()
	if a.restarting {
		a.mu.Unlock()
		return errors.New("重启进行中，请稍后再试")
	}
	a.restarting = true
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.restarting = false
		a.mu.Unlock()
	}()

	if a.sessions != nil {
		a.sessions.CleanupAllNatRules()
		a.sessions.StopFakeDNS()
	}
	cleanupTunnelInterfaces()
	if a.db != nil {
		if err := a.db.Close(); err != nil {
			base.Warn("db stop before cluster restart:", err)
		}
	}
	return base.RestartProcess()
}

func (a *ClusterActions) UpgradeNode(context.Context) error {
	if a.upgrader == nil {
		return errors.New("升级器未初始化")
	}
	info, needUpgrade, err := a.upgrader.Check(base.GetCfg().UpgradeSource)
	if err != nil {
		return err
	}
	if !needUpgrade {
		return nil
	}
	progress := make(chan base.UpgradeProgress, 32)
	done := make(chan struct{})
	var failed string
	base.SafeGo(func() {
		for item := range progress {
			if item.Error != "" {
				failed = item.Error
			}
		}
		close(done)
	})
	a.upgrader.Run(info, progress)
	<-done
	if failed != "" {
		return errors.New(failed)
	}
	return nil
}

func (a *ClusterActions) UpdateNode(newNodeID, name, adminAddr string) error {
	oldID := a.nodeID
	if a.manager != nil {
		oldID = a.manager.NodeID()
	}
	newNodeID = strings.TrimSpace(newNodeID)
	if newNodeID == "" {
		newNodeID = oldID
	}
	if newNodeID != oldID {
		if a.manager != nil {
			a.manager.Suspend()
			defer a.manager.Resume()
		}
		if err := a.clusterNodes.Rename(oldID, newNodeID); err != nil {
			return err
		}
		a.nodeID = newNodeID
		if a.manager != nil {
			a.manager.SetNodeID(newNodeID)
		}
	}
	info := cluster.LocalNodeInfo{NodeID: newNodeID, Name: name, AdminAddr: adminAddr}
	if a.manager != nil {
		nodeInfo := a.manager.NodeInfo()
		if info.Name == "" {
			info.Name = nodeInfo.Name
		}
		if info.AdminAddr == "" {
			info.AdminAddr = nodeInfo.AdminAddr
		}
	}
	if err := info.Save(); err != nil {
		return err
	}
	if a.manager != nil {
		a.manager.SetNodeInfo(info)
	}
	return a.clusterNodes.UpdateInfo(info.NodeID, info.Name, info.AdminAddr)
}

func cleanupTunnelInterfaces() {
	its, err := net.Interfaces()
	if err != nil {
		base.Error("清理隧道网卡失败:", err)
		return
	}
	for _, v := range its {
		if !strings.HasPrefix(v.Name, "lvtap") {
			continue
		}
		link, err := netlink.LinkByName(v.Name)
		if err != nil {
			continue
		}
		_ = netlink.LinkDel(link)
	}
}
