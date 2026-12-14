package admin

import (
	"bufio"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
)

// 日志文件名与日期格式，与 base 包内日志配置保持一致
const (
	syslogLogName    = "remlink.log"
	syslogDateFormat = "2006-01-02"
)

// 历史日志条目，字段与实时推送的 SyslogEntry 保持一致
type SyslogHistoryEntry struct {
	Level string `json:"level"`
	Time  string `json:"time"`
	Msg   string `json:"msg"`
}

// 日志行格式：时间 文件:行 [级别] 内容
var syslogLineRe = regexp.MustCompile(`^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})\s+([^:\s]+:\d+):\s+\[(\w+)\]\s+(.*)$`)

// 返回历史日志是否可用（后台已配置 log_path）
func (a *Api) SyslogHistoryEnabled(w http.ResponseWriter, r *http.Request) {
	RespSuccess(w, map[string]any{
		"enabled": base.GetCfg().LogPath != "",
	})
}

// 列出 log_path 下按天切割的日志日期
func (a *Api) SyslogHistoryDates(w http.ResponseWriter, r *http.Request) {
	cfg := base.GetCfg()
	if cfg.LogPath == "" {
		RespError(w, RespInternalErr, "未配置文件日志路径，无法查看历史日志")
		return
	}
	entries, err := os.ReadDir(cfg.LogPath)
	if err != nil {
		RespError(w, RespInternalErr, "读取日志目录失败: "+err.Error())
		return
	}
	var dates []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if name == syslogLogName {
			dates = append(dates, time.Now().Format(syslogDateFormat))
			continue
		}
		if after, ok := strings.CutPrefix(name, syslogLogName+"."); ok {
			d := after
			if _, err := time.Parse(syslogDateFormat, d); err == nil {
				dates = append(dates, d)
			}
		}
	}
	// 日期倒序
	for i, j := 0, len(dates)-1; i < j; i, j = i+1, j-1 {
		dates[i], dates[j] = dates[j], dates[i]
	}
	RespSuccess(w, map[string]any{"dates": dates})
}

// 按天查询历史日志，支持级别过滤、关键字匹配与分页
func (a *Api) SyslogHistoryList(w http.ResponseWriter, r *http.Request) {
	cfg := base.GetCfg()
	if cfg.LogPath == "" {
		RespError(w, RespInternalErr, "未配置文件日志路径，无法查看历史日志")
		return
	}

	// 日期默认今天
	date := r.FormValue("date")
	if date == "" {
		date = time.Now().Format(syslogDateFormat)
	}
	if _, err := time.Parse(syslogDateFormat, date); err != nil {
		RespError(w, RespParamErr, "日期格式应为 YYYY-MM-DD")
		return
	}

	level := strings.TrimSpace(r.FormValue("level"))
	keyword := strings.TrimSpace(r.FormValue("keyword"))

	page, _ := strconv.Atoi(r.FormValue("page"))
	lastPage := page < 0
	if page <= 0 {
		page = 1
	}
	pageSize, _ := strconv.Atoi(r.FormValue("page_size"))
	if pageSize <= 0 {
		pageSize = 100
	}
	if pageSize > 1000 {
		pageSize = 1000
	}

	candidates := []string{filepath.Join(cfg.LogPath, syslogLogName+"."+date)}
	if date == time.Now().Format(syslogDateFormat) {
		candidates = append(candidates, filepath.Join(cfg.LogPath, syslogLogName))
	}
	var f *os.File
	var openErr error
	for _, p := range candidates {
		f, openErr = os.Open(p)
		if openErr == nil {
			break
		}
	}
	if f == nil {
		if os.IsNotExist(openErr) {
			RespSuccess(w, map[string]any{
				"count":     0,
				"page":      page,
				"page_size": pageSize,
				"datas":     []SyslogHistoryEntry{},
			})
			return
		}
		RespError(w, RespInternalErr, "打开日志文件失败: "+openErr.Error())
		return
	}
	defer f.Close()

	// 流式扫描；page=-1 时只保留最后一页，避免逐页全文件扫描
	start := (page - 1) * pageSize
	end := start + pageSize
	total := 0
	datas := make([]SyslogHistoryEntry, 0, pageSize)
	lastIdx := -1
	appendEntry := func(item SyslogHistoryEntry) {
		if lastPage {
			if len(datas) >= pageSize {
				datas = datas[1:]
			}
			datas = append(datas, item)
			lastIdx = len(datas) - 1
			return
		}
		if total >= start && total < end {
			datas = append(datas, item)
			lastIdx = len(datas) - 1
		} else {
			lastIdx = -1
		}
	}

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 1024*1024), 4*1024*1024) // 支持长行
	for scanner.Scan() {
		line := scanner.Text()
		m := syslogLineRe.FindStringSubmatch(line)
		if m == nil {
			// 拼接上一条处于窗口内的条目
			if lastIdx >= 0 {
				datas[lastIdx].Msg += "\n" + strings.TrimRight(line, "\r")
			}
			continue
		}
		lvl := m[3]
		msg := strings.TrimRight(m[4], "\r\n")
		if level != "" && !strings.EqualFold(lvl, level) {
			lastIdx = -1
			continue
		}
		if keyword != "" && !strings.Contains(msg, keyword) {
			lastIdx = -1
			continue
		}

		timeStr := m[1]
		if len(timeStr) >= 19 {
			timeStr = timeStr[:4] + "-" + timeStr[5:7] + "-" + timeStr[8:]
		}
		appendEntry(SyslogHistoryEntry{Level: lvl, Time: timeStr, Msg: msg})
		total++
	}
	if err := scanner.Err(); err != nil {
		RespError(w, RespInternalErr, "读取日志文件失败: "+err.Error())
		return
	}

	// 仅在首次打开某日日志时记一条审计，避免瀑布流滚动逐页刷审计
	if page == 1 || lastPage {
		detail := "级别=" + level + ", 关键字=" + keyword + ", 命中=" + strconv.Itoa(total)
		dbdata.AdminLogs.AdminLog("系统设置", "查看历史系统日志:"+date, detail, r.RemoteAddr)
	}

	responsePage := page
	if lastPage {
		responsePage = (total + pageSize - 1) / pageSize
		if responsePage < 1 {
			responsePage = 1
		}
	}
	RespSuccess(w, map[string]any{
		"count":     total,
		"page":      responsePage,
		"page_size": pageSize,
		"datas":     datas,
	})
}

// 构造 /set/syslog/ws 路由处理器，ws 由 App 在启动时注入
func syslogWSHandler(ws http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ws != nil {
			ws.ServeHTTP(w, r)
		}
	}
}
