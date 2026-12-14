package cluster

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

type LocalNodeInfo struct {
	NodeID    string `json:"node_id"`
	Name      string `json:"name"`
	AdminAddr string `json:"admin_addr"`
}

func nodeInfoPath() string {
	cwdPath := filepath.Join("conf", "node.json")
	if _, err := os.Stat(filepath.Join("conf", "db.json")); err == nil {
		return cwdPath
	}
	if exe, err := os.Executable(); err == nil {
		exePath := filepath.Join(filepath.Dir(exe), "conf", "node.json")
		if _, err := os.Stat(filepath.Dir(exePath)); err == nil {
			return exePath
		}
	}
	return cwdPath
}

// 读取节点身份文件，不存在时用启动参数初始化
func LoadNodeInfo(cfgNodeID, cfgName, cfgAdminAddr string) (LocalNodeInfo, error) {
	cfgNodeID = strings.TrimSpace(cfgNodeID)
	cfgName = strings.TrimSpace(cfgName)
	cfgAdminAddr = strings.TrimSpace(cfgAdminAddr)

	var info LocalNodeInfo
	b, err := os.ReadFile(nodeInfoPath())
	if err != nil && !os.IsNotExist(err) {
		return info, err
	}
	exists := err == nil
	if exists {
		if err := json.Unmarshal(b, &info); err != nil {
			return info, err
		}
	}

	if cfgNodeID != "" {
		if info.NodeID != "" && info.NodeID != cfgNodeID {
			return info, errors.New("节点 ID 与 conf/node.json 不一致")
		}
		info.NodeID = cfgNodeID
	}
	if info.NodeID == "" {
		buf := make([]byte, 16)
		if _, err := rand.Read(buf); err != nil {
			return info, err
		}
		info.NodeID = hex.EncodeToString(buf)
	}
	if info.Name == "" {
		info.Name = cfgName
	}
	if info.AdminAddr == "" {
		info.AdminAddr = cfgAdminAddr
	}

	if !exists || cfgNodeID != "" || info.Name != "" || info.AdminAddr != "" {
		if err := info.Save(); err != nil {
			return info, err
		}
	}
	return info, nil
}

func (info LocalNodeInfo) Save() error {
	info.NodeID = strings.TrimSpace(info.NodeID)
	info.Name = strings.TrimSpace(info.Name)
	info.AdminAddr = strings.TrimSpace(info.AdminAddr)
	if info.NodeID == "" {
		return errors.New("缺少 node_id")
	}
	if err := os.MkdirAll("conf", 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(nodeInfoPath(), b, 0o600)
}
