package base

import (
	"fmt"
	"log"
	"os"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	LogLevelTrace = iota
	LogLevelDebug
	LogLevelInfo
	LogLevelWarn
	LogLevelError
	LogLevelFatal
)

type SyslogEntry struct {
	Level string `json:"level"`
	Time  string `json:"time"`
	Msg   string `json:"msg"`
}

type WarnLimiter struct {
	mu       sync.Mutex
	last     map[string]time.Time
	interval time.Duration
}

func NewWarnLimiter(interval time.Duration) *WarnLimiter {
	return &WarnLimiter{last: make(map[string]time.Time), interval: interval}
}

func (t *WarnLimiter) Allow(key string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if lt, ok := t.last[key]; ok && now.Sub(lt) < t.interval {
		return false
	}
	t.last[key] = now
	return true
}

func (t *WarnLimiter) Clear(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, v := range t.last {
		if now.Sub(v) >= t.interval {
			delete(t.last, k)
		}
	}
}

type Logger struct {
	lw        atomic.Pointer[logWriter]
	std       atomic.Pointer[log.Logger]
	level     atomic.Int32
	server    *log.Logger
	broadcast chan SyslogEntry
}

func NewLogger() *Logger {
	return &Logger{broadcast: make(chan SyslogEntry, 2048)}
}

var logger *Logger

func Log() *Logger {
	if logger == nil {
		logger = NewLogger()
	}
	return logger
}

var (
	levels = map[int]string{
		LogLevelTrace: "Trace",
		LogLevelDebug: "Debug",
		LogLevelInfo:  "Info",
		LogLevelWarn:  "Warn",
		LogLevelError: "Error",
		LogLevelFatal: "Fatal",
	}

	dateFormat = "2006-01-02"
	logName    = "remlink.log"
)

type logWriter struct {
	mu        sync.Mutex
	UseStdout bool
	FileName  string
	File      *os.File
	NowDate   string
}

func (lw *logWriter) Write(p []byte) (n int, err error) {
	lw.mu.Lock()
	defer lw.mu.Unlock()

	if lw.UseStdout {
		return lw.File.Write(p)
	}

	date := time.Now().Format(dateFormat)
	if lw.NowDate != date {
		_ = lw.File.Close()
		_ = os.Rename(lw.FileName, lw.FileName+"."+lw.NowDate)
		lw.NowDate = date
		lw.newFile()
	}
	return lw.File.Write(p)
}

func (lw *logWriter) newFile() {
	if lw.UseStdout {
		lw.File = os.Stdout
		return
	}

	f, err := os.OpenFile(lw.FileName, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] 无法打开日志文件 %s: %v，回退到标准输出\n", lw.FileName, err)
		lw.File = os.Stdout
		lw.UseStdout = true
		return
	}
	lw.File = f
}

func (l *Logger) Init(cfg *ServerConfig) {
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	lw := l.newLw(cfg)
	l.lw.Store(lw)
	l.std.Store(log.New(lw, "", log.LstdFlags|log.Lshortfile))
	l.SetLevel(cfg.LogLevel)
	l.server = log.New(&sLogWriter{}, "[http_server]", log.LstdFlags|log.Lshortfile)
}

func (l *Logger) Reinit(cfg *ServerConfig) {
	oldLw := l.lw.Load()

	if cfg.LogPath != "" {
		CreateDir(cfg.LogPath)
	}

	newLw := l.newLw(cfg)
	l.lw.Store(newLw)
	l.std.Store(log.New(newLw, "", log.LstdFlags|log.Lshortfile))
	l.SetLevel(cfg.LogLevel)

	if oldLw != nil && !oldLw.UseStdout && oldLw.File != nil {
		oldLw.mu.Lock()
		_ = oldLw.File.Close()
		oldLw.mu.Unlock()
	}

	if !newLw.UseStdout {
		Info("日志文件路径已切换: " + newLw.FileName)
	}
}

func (l *Logger) newLw(cfg *ServerConfig) *logWriter {
	lw := &logWriter{
		UseStdout: cfg.LogPath == "",
		FileName:  path.Join(cfg.LogPath, logName),
		NowDate:   time.Now().Format(dateFormat),
	}
	lw.newFile()
	return lw
}

func (l *Logger) SetLevel(level string) {
	l.level.Store(int32(logLevel2Int(level)))
}

func (l *Logger) Writer() *logWriter {
	return l.lw.Load()
}

func (l *Logger) Server() *log.Logger {
	return l.server
}

func (l *Logger) Level() int {
	return int(l.level.Load())
}

func (l *Logger) Syslog() chan SyslogEntry {
	return l.broadcast
}

func (l *Logger) output(lvl int, s ...any) {
	msg := fmt.Sprintln(s...)
	if lgr := l.std.Load(); lgr != nil {
		_ = lgr.Output(3, fmt.Sprintf("[%s] ", levels[lvl])+msg)
	} else {
		fmt.Fprint(os.Stderr, fmt.Sprintf("[%s] ", levels[lvl])+msg)
	}
	l.broadcastSyslog(lvl, msg)
}

func (l *Logger) broadcastSyslog(lvl int, msg string) {
	entry := SyslogEntry{
		Level: levels[lvl],
		Time:  time.Now().Format("2006-01-02 15:04:05"),
		Msg:   strings.TrimSuffix(msg, "\n"),
	}
	select {
	case l.broadcast <- entry:
	default:
	}
}

func (l *Logger) Trace(v ...any) {
	if l.Level() > LogLevelTrace {
		return
	}
	l.output(LogLevelTrace, v...)
}

func (l *Logger) Debug(v ...any) {
	if l.Level() > LogLevelDebug {
		return
	}
	l.output(LogLevelDebug, v...)
}

func (l *Logger) Info(v ...any) {
	if l.Level() > LogLevelInfo {
		return
	}
	l.output(LogLevelInfo, v...)
}

func (l *Logger) Warn(v ...any) {
	if l.Level() > LogLevelWarn {
		return
	}
	l.output(LogLevelWarn, v...)
}

func (l *Logger) Error(v ...any) {
	if l.Level() > LogLevelError {
		return
	}
	l.output(LogLevelError, v...)
}

type sLogWriter struct{}

func (w *sLogWriter) Write(p []byte) (n int, err error) {
	if GetCfg().HttpServerLog {
		return os.Stderr.Write(p)
	}
	return 0, nil
}

func logLevel2Int(l string) int {
	lvl := LogLevelInfo
	for k, v := range levels {
		if strings.EqualFold(l, v) {
			lvl = k
		}
	}
	return lvl
}

func GetBaseLw() *logWriter {
	return Log().Writer()
}

func GetServerLog() *log.Logger {
	return Log().Server()
}

func GetLogLevel() int {
	return Log().Level()
}

func GetLogLevelName(l int) string {
	if name, ok := levels[l]; ok {
		return name
	}
	return "Unknown"
}

func Syslog() chan SyslogEntry {
	return Log().Syslog()
}

func ReinitLog() {
	Log().Reinit(GetCfg())
}

func Trace(v ...any) {
	Log().Trace(v...)
}

func Debug(v ...any) {
	Log().Debug(v...)
}

func Info(v ...any) {
	Log().Info(v...)
}

func Warn(v ...any) {
	Log().Warn(v...)
}

func Error(v ...any) {
	Log().Error(v...)
}

// 记录错误后 panic
func Fail(v ...any) {
	msg := fmt.Sprint(v...)
	Error(msg)
	panic(msg)
}
