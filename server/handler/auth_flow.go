// Flow 负责把认证管道结果分发给三端回调

package handler

import (
	"net/http"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/service"
)

// 三端对认证终态的响应回调
type FlowCallbacks struct {
	OnPass      func(flow *Flow, w http.ResponseWriter, r *http.Request) // 认证通过
	OnChallenge func(flow *Flow, w http.ResponseWriter, r *http.Request) // 需要二次挑战
	OnFail      func(flow *Flow, w http.ResponseWriter, r *http.Request) // 认证失败
}

// 承载一次认证流程的结果和请求元信息
type Flow struct {
	Result     *auth.PipelineResult
	Ctx        *auth.Context // 唯一认证状态
	RemoteAddr string        // 当前请求地址，仅用于锁定与审计
	Source     string        // 来源标识：native / webauth / portal，用于日志标注
	Callbacks  FlowCallbacks
	Session    *AuthSession // 非 nil 时，savePendingState 在写回断点后持久化会话

	locks        *auth.LockManager
	authSessions authSessions
	authSvc      *auth.Service
	audit        *service.AuditLog
}

// 返回首个认证身份
func (f *Flow) username() string {
	if f == nil || f.Ctx == nil {
		return ""
	}
	return f.Ctx.Conn.Username
}

// 返回连接快照
func (f *Flow) conn() auth.ConnInfo {
	if f == nil || f.Ctx == nil {
		return auth.ConnInfo{}
	}
	return f.Ctx.Conn
}

// 首次执行认证管道并按结果分发
func (f *Flow) Run(w http.ResponseWriter, r *http.Request) {
	result := f.authSvc.Authenticate(f.Ctx)
	f.dispatch(w, r, result)
}

// 认证失败日志与审计
func (f *Flow) RecordFail() {
	info := authFailMessage(f.Result.Err)
	if f.Source != "" {
		info = "[" + f.Source + "]" + info
	}
	conn := f.conn()
	conn.Username = f.username()
	conn.RemoteAddr = f.RemoteAddr
	f.audit.RecordFail(conn, info, f.Source == "门户")
}

// 从挂起状态恢复管道并按结果分发
func (f *Flow) Resume(w http.ResponseWriter, r *http.Request, input auth.ChallengeInput) {
	if f.Session != nil && f.authSessions != nil {
		defer f.authSessions.Lock(f.Session.SessionID)()
	}
	result := f.authSvc.Resume(f.Ctx, input, nil)
	f.dispatch(w, r, result)
}

// 分发一个已算好的管道结果，不重新执行管道（供原生管道复用）
func (f *Flow) Dispatch(w http.ResponseWriter, r *http.Request, result *auth.PipelineResult) {
	f.dispatch(w, r, result)
}

func (f *Flow) dispatch(w http.ResponseWriter, r *http.Request, result *auth.PipelineResult) {
	f.Result = result
	f.RemoteAddr = r.RemoteAddr

	switch result.Result {
	case auth.StepPass:
		f.locks.Success(f.username(), f.RemoteAddr)
		if f.Callbacks.OnPass != nil {
			f.Callbacks.OnPass(f, w, r)
		}

	case auth.StepFail:
		if !result.CheckFailed {
			f.locks.Fail(f.username(), f.RemoteAddr)
		}
		if f.Callbacks.OnFail != nil {
			f.Callbacks.OnFail(f, w, r)
		}

	case auth.StepPending:
		f.handlePendingLock(result)
		if f.Callbacks.OnChallenge != nil {
			f.Callbacks.OnChallenge(f, w, r)
		}

	default:
		f.locks.Fail(f.username(), f.RemoteAddr)
		base.Warn("认证管道返回未知结果:", result.Result)
		if f.Callbacks.OnFail != nil {
			f.Callbacks.OnFail(f, w, r)
		}
	}
}

// 判断是否首次进入挑战
func (f *Flow) isNewChallenge(result *auth.PipelineResult) bool {
	if result.IsRetry(f.Ctx) {
		return false
	}
	if result.Challenge == nil {
		return false
	}
	return true
}

// 更新挑战阶段的锁定计数
func (f *Flow) handlePendingLock(result *auth.PipelineResult) {
	if f.isNewChallenge(result) {
		f.locks.StageSuccess(f.username(), f.RemoteAddr)
	} else {
		f.locks.ChallengeFail(f.username(), f.RemoteAddr)
	}
}

// 把挑战断点写回认证会话（管道断点由 auth 域保管，此处只持久化会话元信息）
func (f *Flow) savePendingState() {
	if f.Result == nil || f.Result.Result != auth.StepPending {
		return
	}
	if f.Session != nil && f.Session.SessionID != "" {
		f.authSessions.Save(f.Session.SessionID, f.Session)
	}
}
