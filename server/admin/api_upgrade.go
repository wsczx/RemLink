package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
)

var (
	upgradeMux   sync.Mutex
	upgradeState *UpgradeState
)

type UpgradeState struct {
	Running  bool              `json:"running"`
	Stage    string            `json:"stage"`
	Progress int               `json:"progress"`
	Error    string            `json:"error,omitempty"`
	Info     *base.ReleaseInfo `json:"info,omitempty"`
}

// 读取用户配置的更新源（github / gitee）
func getUpgradeSource() string {
	sc := &dbdata.SettingServerConfig{}
	if err := dbdata.Settings.Get(sc); err != nil {
		return "github"
	}
	return sc.Config.UpgradeSource
}

// 检查是否有新版本
func (a *Api) CheckUpgrade(w http.ResponseWriter, r *http.Request) {
	info, needUpgrade, err := a.Upgrader.Check(getUpgradeSource())
	if err != nil {
		RespError(w, RespInternalErr, "检查更新失败: ", err)
		return
	}

	data := map[string]any{
		"current_version": "v" + base.Version(),
		"need_upgrade":    needUpgrade,
		"upgrade_source":  info.UpgradeSource,
		"latest":          info,
	}
	RespSuccess(w, data)
}

func (a *Api) StartUpgrade(w http.ResponseWriter, r *http.Request) {
	upgradeMux.Lock()
	if upgradeState != nil && upgradeState.Running {
		upgradeMux.Unlock()
		RespError(w, RespInternalErr, "已有升级任务在运行")
		return
	}

	info, needUpgrade, err := a.Upgrader.Check(getUpgradeSource())
	if err != nil {
		upgradeMux.Unlock()
		RespError(w, RespInternalErr, "获取更新信息失败: ", err)
		return
	}
	if !needUpgrade {
		upgradeMux.Unlock()
		RespError(w, RespParamErr, "当前已是最新版本")
		return
	}

	upgradeState = &UpgradeState{
		Running: true,
		Stage:   "downloading",
		Info:    info,
	}
	upgradeMux.Unlock()

	defer func() {
		upgradeMux.Lock()
		if upgradeState != nil {
			upgradeState.Running = false
			if upgradeState.Stage != "done" && upgradeState.Stage != "error" {
				upgradeState.Stage = "error"
				upgradeState.Error = "升级异常中断"
			}
		}
		upgradeMux.Unlock()
	}()

	dbdata.AdminLogs.AdminLog("系统设置", "在线升级", fmt.Sprintf("从 %s 升级到 %s", base.Version(), info.Version), r.RemoteAddr)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	flusher, ok := w.(http.Flusher)
	if !ok {
		base.Error("在线升级: http.Flusher 接口不支持")
		return
	}
	if err := http.NewResponseController(w).SetWriteDeadline(time.Time{}); err != nil {
		base.Error("在线升级: 关闭写超时失败:", err)
	}

	progressCh := make(chan base.UpgradeProgress, 10)

	base.SafeGo(func() { a.Upgrader.Run(info, progressCh) })

	for {
		select {
		case <-r.Context().Done():
			return
		case p, ok := <-progressCh:
			if !ok {
				return
			}

			upgradeMux.Lock()
			if upgradeState != nil {
				upgradeState.Stage = p.Stage
				upgradeState.Progress = p.Progress
				upgradeState.Error = p.Error
			}
			upgradeMux.Unlock()

			data, _ := json.Marshal(p)
			if _, err := fmt.Fprintf(w, "data: %s\n\n", data); err != nil {
				base.Error("在线升级: 写入进度失败:", err)
				return
			}
			flusher.Flush()

			if p.Stage == "done" || p.Stage == "error" {
				return
			}
		}
	}
}

// 升级状态轮询
func (a *Api) UpgradeStatusHandler(w http.ResponseWriter, r *http.Request) {
	upgradeMux.Lock()
	state := upgradeState
	var (
		running  bool
		stage    string
		progress int
		errStr   string
	)
	if state != nil {
		running, stage, progress, errStr = state.Running, state.Stage, state.Progress, state.Error
	}
	upgradeMux.Unlock()

	if state == nil {
		RespSuccess(w, map[string]any{
			"running": false,
			"stage":   "idle",
		})
		return
	}

	RespSuccess(w, map[string]any{
		"running":  running,
		"stage":    stage,
		"progress": progress,
		"error":    errStr,
	})
}
