package admin

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/skip2/go-qrcode"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/jwt"
	"github.com/wsczx/remlink/pkg/notify"
	"github.com/wsczx/remlink/pkg/utils"
	mail "github.com/xhit/go-simple-mail/v2"
)

func (a *Api) UserList(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	prefix := strings.TrimSpace(r.FormValue("prefix"))
	userType := strings.TrimSpace(r.FormValue("type"))
	group := strings.TrimSpace(r.FormValue("group"))
	status := strings.TrimSpace(r.FormValue("status"))
	expiry := strings.TrimSpace(r.FormValue("expiry"))
	page, pageSize := parsePaging(r)

	// 查询前缀匹配 + 类型 / 用户组 / 状态 筛选
	var wheres []string
	var args []any
	if len(prefix) > 0 {
		fuzzy := "%" + prefix + "%"
		wheres = append(wheres, "(username LIKE ? OR nickname LIKE ? OR email LIKE ? OR "+dbdata.QuoteIdent("type")+" LIKE ?)")
		args = append(args, fuzzy, fuzzy, fuzzy, fuzzy)
	}
	if userType != "" {
		wheres = append(wheres, dbdata.QuoteIdent("type")+" = ?")
		args = append(args, userType)
	}
	if status != "" {
		wheres = append(wheres, "status = ?")
		args = append(args, status)
	}
	if expiry != "" {
		now := time.Now()
		switch expiry {
		case "expired":
			wheres = append(wheres, "status = 1 AND limittime IS NOT NULL AND limittime < ?")
			args = append(args, now)
		case "valid":
			wheres = append(wheres, "status = 1 AND (limittime IS NULL OR limittime >= ?)")
			args = append(args, now)
		}
	}

	if group != "" {
		wheres = append(wheres, dbdata.QuoteIdent("groups")+" LIKE ? ESCAPE '\\'")
		args = append(args, "%\""+utils.EscapeLike(group)+"\"%")
	}

	where := strings.Join(wheres, " AND ")
	datas, count, err := dbdata.Users.FindPage(page, pageSize, where, args...)
	if !checkPageError(w, err) {
		return
	}
	// 统计卡片按"当前筛选条件下的全量数据"聚合，不受分页影响
	stats, err := userListStats(wheres, args)
	if err != nil && !utils.CheckErrNotFound(err) {
		RespError(w, RespInternalErr, err)
		return
	}

	data := map[string]any{
		"count":          count,
		"page_size":      pageSize,
		"datas":          datas,
		"stats_total":    stats.Total,
		"stats_local":    stats.Local,
		"stats_external": stats.External,
		"stats_active":   stats.Active,
		"stats_disable":  stats.Disable,
	}

	RespSuccess(w, data)
}

// 在数据库侧做聚合统计（COUNT + CASE WHEN）
// 不全量加载用户对象；external 覆盖所有非本地用户类型（ldap/radius/wxwork/dingtalk/feishu/external）
func userListStats(wheres []string, args []any) (dbdata.UserStats, error) {
	where := ""
	if len(wheres) > 0 {
		where = strings.Join(wheres, " AND ")
	}
	return dbdata.Users.StatsWhere(where, args...)
}

func (a *Api) UserDetail(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r, "用户名错误")
	if !ok {
		return
	}
	data, err := dbdata.Users.GetByID(id)
	detailResp(w, data, err, "用户名错误")
}

func (a *Api) UserSet(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()

	data := &dbdata.User{}
	if err := readJSON(w, r, 1<<16, data); err != nil {
		return
	}

	if data.PinCode != "" {
		if err := utils.CheckPasswordPolicy(data.PinCode); err != nil {
			RespError(w, RespParamErr, err.Error())
			return
		}
	}
	groupsChanged := false
	old := &dbdata.User{}
	if data.Id > 0 {
		if oldUser, err := dbdata.Users.GetByID(data.Id); err == nil {
			old = oldUser
			groupsChanged = !slices.Equal(old.Groups, data.Groups)
		}
	} else if dbdata.Users.GetByUsername(data.Username, old) == nil {
		groupsChanged = !slices.Equal(old.Groups, data.Groups)
	}
	plainpwd, pwdChanged, err := a.Service.SaveUser(data)
	if err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	if groupsChanged {
		a.Service.RevokeJwt(data.Username)
	}

	// 审计日志
	dbdata.AdminLogs.AdminLog("用户管理", data.Username, "创建/修改了用户", r.RemoteAddr)

	// 发送邮件（邮件中包含明文密码）；仅在密码确实变更（新建或显式改密）时下发
	if data.SendEmail && pwdChanged {
		data.PinCode = plainpwd
		if err := userAccountMail(data); err != nil {
			RespError(w, RespInternalErr, err)
			return
		}
	}
	a.Service.ApplyUserChange(data, pwdChanged)
	RespSuccess(w, nil)
}

func (a *Api) UserDel(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r, "用户id错误")
	if !ok {
		return
	}
	user, err := dbdata.Users.GetByID(id)
	if err != nil {
		RespError(w, RespParamErr, "用户id错误")
		return
	}
	if err := dbdata.Users.Delete(id); err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	a.Service.DeleteUser(user)
	dbdata.AdminLogs.AdminLog("用户管理", user.Username, "删除了用户", r.RemoteAddr)
	RespSuccess(w, nil)
}

func (a *Api) UserOtpQr(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	b64S := r.FormValue("b64")
	idS := r.FormValue("id")
	id, _ := strconv.Atoi(idS)

	var b64 bool
	if b64S == "1" {
		b64 = true
	}
	data, err := userOtpQr(id, b64)
	if err != nil {
		base.Error(err)
	}
	io.WriteString(w, data)
}

func userOtpQr(uid int, b64 bool) (string, error) {
	var user dbdata.User
	err := dbdata.Users.FindByID(uid, &user)
	if err != nil {
		return "", err
	}

	issuer := url.QueryEscape(base.GetCfg().Issuer)
	qrstr := fmt.Sprintf("otpauth://totp/%s:%s?issuer=%s&secret=%s", issuer, user.Email, issuer, user.OtpSecret)
	qr, _ := qrcode.New(qrstr, qrcode.High)

	if b64 {
		data, err := qr.PNG(300)
		if err != nil {
			return "", err
		}
		s := base64.StdEncoding.EncodeToString(data)
		return s, nil
	}

	buf := bytes.NewBuffer(nil)
	err = qr.Write(300, buf)
	return buf.String(), err
}

// 在线用户
func (a *Api) UserOnline(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	search_cate := r.FormValue("search_cate")
	search_text := r.FormValue("search_text")
	show_sleeper := r.FormValue("show_sleeper")
	showSleeper, _ := strconv.ParseBool(show_sleeper)
	datas := a.Sessions.ListOnline(search_cate, search_text, showSleeper)

	data := map[string]any{
		"count":     len(datas),
		"page_size": dbdata.PageSize,
		"datas":     datas,
	}

	RespSuccess(w, data)
}

func (a *Api) UserOffline(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	token := r.FormValue("token")
	dbdata.AdminLogs.AdminLog("用户管理", token, "踢用户下线", r.RemoteAddr)
	a.Sessions.CloseSess(token, dbdata.UserLogoutAdmin)
	RespSuccess(w, nil)
}

func (a *Api) UserReline(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	token := r.FormValue("token")
	dbdata.AdminLogs.AdminLog("用户管理", token, "断开用户连接", r.RemoteAddr)
	a.Sessions.CloseCSess(token)
	RespSuccess(w, nil)
}

func (a *Api) UserResetTraffic(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	username := strings.TrimSpace(r.FormValue("username"))
	if username == "" {
		RespError(w, RespParamErr, "用户名不能为空")
		return
	}

	u := &dbdata.User{}
	if err := dbdata.Users.GetByUsername(username, u); err != nil {
		RespError(w, RespParamErr, "用户不存在")
		return
	}

	// 重置流量计数和重置时间
	err := dbdata.Users.ResetUserTraffic(username)
	if err != nil {
		RespError(w, RespInternalErr, err)
		return
	}

	dbdata.AdminLogs.AdminLog("用户管理", username, "重置流量配额", r.RemoteAddr)
	RespSuccess(w, nil)
}

// 批量发送邮件
func (a *Api) UserBatchSendEmail(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UserIds []int `json:"user_ids"`
	}

	if err := readJSON(w, r, 1<<16, &req); err != nil {
		return
	}

	if len(req.UserIds) == 0 {
		RespError(w, RespInternalErr, errors.New("用户ID列表不能为空"))
		return
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	successCount := 0
	failCount := 0

	// 限制最大并发数
	maxConcurrency := min(len(req.UserIds), 10)
	concurrencyLimiter := make(chan struct{}, maxConcurrency)

	for _, userId := range req.UserIds {
		wg.Add(1)
		go func(uid int) {
			defer wg.Done()
			concurrencyLimiter <- struct{}{}
			defer func() { <-concurrencyLimiter }()

			user := &dbdata.User{}
			err := dbdata.Users.FindByID(uid, user)
			if err != nil {
				base.Error("批量发送邮件失败，获取用户信息错误:", uid, err)
				mu.Lock()
				failCount++
				mu.Unlock()
				return
			}

			err = userAccountMail(user)
			mu.Lock()
			if err != nil {
				base.Error("批量发送邮件失败:", user.Username, err)
				failCount++
			} else {
				successCount++
			}
			mu.Unlock()
		}(userId)
	}

	wg.Wait()

	msg := fmt.Sprintf("批量发送邮件完成，成功：%d，失败：%d", successCount, failCount)
	dbdata.AdminLogs.AdminLog("用户管理", "批量操作", "批量发送邮件(成功:"+strconv.Itoa(successCount)+",失败:"+strconv.Itoa(failCount)+")", r.RemoteAddr)

	if successCount > 0 {
		RespSuccess(w, msg)
	} else {
		RespError(w, RespInternalErr, errors.New(msg))
	}
}

// 批量删除用户
func (a *Api) UserBatchDelete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UserIds []int `json:"user_ids"`
	}

	if err := readJSON(w, r, 1<<16, &req); err != nil {
		return
	}

	if len(req.UserIds) == 0 {
		RespError(w, RespInternalErr, errors.New("用户ID列表不能为空"))
		return
	}

	successCount := 0
	failCount := 0
	skipCount := 0

	// 一次性查出待删除用户，同时收集 username 供后续吊销 WebVPN 会话
	users, err := dbdata.Users.ByIDs(req.UserIds)
	if err != nil {
		base.Error("批量删除用户-查询失败:", err)
		RespError(w, RespInternalErr, err)
		return
	}
	usernames := make([]string, 0, len(users))
	for _, u := range users {
		usernames = append(usernames, u.Username)
	}

	// 单条 DELETE ... WHERE id IN (?) 一次删完（1 次写，避免逐个 Del 在 SQLite 单写锁下反复竞争导致部分删除失败）
	affected, err := dbdata.Users.DeleteUsersByIDs(req.UserIds)
	if err != nil {
		base.Error("批量删除用户失败:", err)
		RespError(w, RespInternalErr, err)
		return
	}
	successCount = int(affected)
	// 列表里不在库中的（已删除/重复提交）计入跳过
	skipCount = len(req.UserIds) - successCount

	// 删除后统一吊销 WebVPN、门户 JWT 与在线会话
	if len(usernames) > 0 {
		a.Service.RevokeDeletedUsers(usernames)
	}

	dbdata.AdminLogs.AdminLog("用户管理", "批量操作", "批量删除了"+strconv.Itoa(successCount)+"个用户", r.RemoteAddr)

	// 已删除（跳过）的用户不计入失败，避免整批被误报为“删除失败”
	if successCount == 0 && failCount == 0 {
		RespSuccess(w, "所选用户均不存在，无需删除")
		return
	}
	if failCount == 0 {
		RespSuccess(w, fmt.Sprintf("批量删除完成，成功：%d，跳过：%d（已不存在）", successCount, skipCount))
		return
	}
	RespError(w, RespInternalErr, fmt.Errorf("批量删除完成，成功：%d，失败：%d，跳过：%d（已不存在）", successCount, failCount, skipCount))
}

type userAccountMailData struct {
	Issuer       string
	LinkAddr     string
	Group        string
	Username     string
	Nickname     string
	PinCode      string
	LimitTime    string
	OtpImg       string
	OtpImgBase64 string
	DisableOtp   bool
}

func userAccountMail(user *dbdata.User) error {
	// 平台通知
	htmlBody := `
<!DOCTYPE html>
<html lang="en">
<head>
    <meta http-equiv="Content-Type" content="text/html; charset=utf-8"/>
    <title>Hello RemLink!</title>
</head>
<body>
%s
</body>
</html>
`
	dataOther := &dbdata.SettingOther{}
	err := dbdata.Settings.Get(dataOther)
	if err != nil {
		base.Error(err)
		return err
	}
	htmlBody = fmt.Sprintf(htmlBody, dataOther.AccountMail)

	// token有效期3天
	expiresAt := time.Now().Unix() + jwt.JwtUserResetTTLSec
	jwtData := map[string]any{"id": user.Id}
	tokenString, err := jwt.SetJwtData(jwtData, expiresAt)
	if err != nil {
		return err
	}

	setting := &dbdata.SettingOther{}
	err = dbdata.Settings.Get(setting)
	if err != nil {
		base.Error(err)
		return err
	}

	otpData, _ := userOtpQr(user.Id, true)

	data := userAccountMailData{
		Issuer:       base.GetCfg().Issuer,
		LinkAddr:     setting.LinkAddr,
		Group:        strings.Join(user.Groups, ","),
		Username:     user.Username,
		Nickname:     user.Nickname,
		PinCode:      user.PinCode,
		OtpImg:       fmt.Sprintf("https://%s/otp_qr?id=%d&jwt=%s", setting.LinkAddr, user.Id, tokenString),
		OtpImgBase64: "data:image/png;base64," + otpData,
		DisableOtp:   user.DisableOtp,
	}

	if user.Type == "ldap" {
		data.PinCode = "同ldap密码"
	}

	if user.LimitTime == nil {
		data.LimitTime = "无限制"
	} else {
		data.LimitTime = user.LimitTime.Local().Format("2006-01-02")
	}

	w := bytes.NewBufferString("")
	t, _ := template.New("auth_complete").Parse(htmlBody)
	err = t.Execute(w, data)
	if err != nil {
		return err
	}

	var attach *mail.File
	if user.DisableOtp {
		attach = nil
	} else {
		imgData, _ := userOtpQr(user.Id, false)
		attach = &mail.File{
			MimeType: "image/png",
			Name:     "userOtpQr.png",
			Data:     []byte(imgData),
			Inline:   true,
		}
	}

	return notify.SendEmail(notify.Message{
		Subject:    base.GetCfg().Issuer,
		To:         user.Email,
		Body:       w.String(),
		Attachment: attach,
	})
}
