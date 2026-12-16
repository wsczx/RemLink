package admin

import (
	"errors"
	"net/http"
	"regexp"

	"github.com/wsczx/remlink/pkg/utils"

	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/notify"
)

func (a *Api) setOtherGet(data any, w http.ResponseWriter) {
	err := a.DB.Settings.Get(data)
	if err != nil && !utils.CheckErrNotFound(err) {
		RespError(w, RespInternalErr, err)
		return
	}
	switch v := data.(type) {
	case *dbdata.SettingSmtp:
		v.Password = v.Password.Masked()
	case *dbdata.SettingSms:
		v.AliAccessKeySecret = v.AliAccessKeySecret.Masked()
		v.TencentSecretKey = v.TencentSecretKey.Masked()
	}
	RespSuccess(w, data)
}

func (a *Api) setOtherEdit(data any, w http.ResponseWriter, r *http.Request) {
	if err := readJSON(w, r, 1<<21, data); err != nil { // 2MB：放宽品牌 logo/favicon（base64）等配置的保存上限
		return
	}

	switch v := data.(type) {
	case *dbdata.SettingSmtp:
		if v.Password.IsPlaceholder() {
			old := &dbdata.SettingSmtp{}
			if err := a.DB.Settings.Get(old); err == nil {
				v.Password = old.Password
			}
		}
	case *dbdata.SettingSms:
		old := &dbdata.SettingSms{}
		if err := a.DB.Settings.Get(old); err == nil {
			if v.Provider == "" {
				// 关闭短信：仅置空 provider，保留其余已配置字段，避免清空已填配置
				v.AliAccessKeyId = old.AliAccessKeyId
				v.AliAccessKeySecret = old.AliAccessKeySecret
				v.AliSignName = old.AliSignName
				v.AliTemplateCode = old.AliTemplateCode
				v.TencentSecretId = old.TencentSecretId
				v.TencentSecretKey = old.TencentSecretKey
				v.TencentSdkAppId = old.TencentSdkAppId
				v.TencentSignName = old.TencentSignName
				v.TencentTemplateId = old.TencentTemplateId
				v.TencentRegion = old.TencentRegion
			} else {
				// 启用/编辑：仅当密钥为占位符时沿用旧值，空串视为用户主动清空
				if v.AliAccessKeySecret.IsPlaceholder() {
					v.AliAccessKeySecret = old.AliAccessKeySecret
				}
				if v.TencentSecretKey.IsPlaceholder() {
					v.TencentSecretKey = old.TencentSecretKey
				}
			}
		}
	}
	if err := a.DB.Settings.Save(data); err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	switch v := data.(type) {
	case *dbdata.SettingSmtp:
		v.Password = v.Password.Masked()
	case *dbdata.SettingSms:
		v.AliAccessKeySecret = v.AliAccessKeySecret.Masked()
		v.TencentSecretKey = v.TencentSecretKey.Masked()
	}
	RespSuccess(w, data)
}

func (a *Api) SetOtherSmtp(w http.ResponseWriter, r *http.Request) {
	data := &dbdata.SettingSmtp{}
	a.setOtherGet(data, w)
}

func (a *Api) SetOtherSmtpEdit(w http.ResponseWriter, r *http.Request) {
	data := &dbdata.SettingSmtp{}
	a.setOtherEdit(data, w, r)
	a.DB.AdminLogs.AdminLog("系统设置", "SMTP配置", "修改了SMTP配置", r.RemoteAddr)
}

func (a *Api) SetOtherSmtpTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		To string `json:"to"`
	}
	if err := readJSON(w, r, 1<<21, &req); err != nil {
		return
	}
	if req.To == "" {
		RespError(w, RespParamErr, errors.New("测试邮箱不能为空"))
		return
	}

	smtpCfg := &dbdata.SettingSmtp{}
	if err := a.DB.Settings.Get(smtpCfg); err != nil {
		RespError(w, RespInternalErr, errors.New("SMTP配置未找到"))
		return
	}
	if smtpCfg.Host == "" {
		RespError(w, RespParamErr, errors.New("SMTP服务未配置"))
		return
	}

	if err := notify.SendEmailTest(dbdata.ToSmtpConfig(smtpCfg), req.To); err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	RespSuccess(w, "邮件发送成功")
}

func (a *Api) SetOther(w http.ResponseWriter, r *http.Request) {
	data := &dbdata.SettingOther{}
	a.setOtherGet(data, w)
}

func (a *Api) SetOtherEdit(w http.ResponseWriter, r *http.Request) {
	data := &dbdata.SettingOther{}
	a.setOtherEdit(data, w, r)
	a.DB.AdminLogs.AdminLog("系统设置", "通用设置", "修改了通用设置", r.RemoteAddr)
}

func (a *Api) SetOtherAuditLog(w http.ResponseWriter, r *http.Request) {
	data, err := a.DB.Settings.GetAuditLog()
	if err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	auditInterval := base.GetCfg().AuditInterval

	resp := map[string]any{
		"life_day":       data.LifeDay,
		"clear_time":     data.ClearTime,
		"audit_interval": auditInterval,
	}
	RespSuccess(w, resp)
}

func (a *Api) SetOtherAuditLogEdit(w http.ResponseWriter, r *http.Request) {
	data := &dbdata.SettingAuditLog{}
	if err := readJSON(w, r, 1<<21, data); err != nil {
		return
	}
	if data.LifeDay < 0 || data.LifeDay > 365 {
		RespError(w, RespParamErr, errors.New("日志存储时长范围在 0 ~ 365"))
		return
	}
	ok, _ := regexp.Match("^([0-9]|0[0-9]|1[0-9]|2[0-3]):([0][0])$", []byte(data.ClearTime))
	if !ok {
		RespError(w, RespParamErr, errors.New("每天清理时间填写有误"))
		return
	}
	if err := a.DB.Settings.Save(data); err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	a.DB.AdminLogs.AdminLog("系统设置", "审计日志设置", "修改了审计日志设置", r.RemoteAddr)
	RespSuccess(w, data)
}

func (a *Api) SetOtherSms(w http.ResponseWriter, r *http.Request) {
	data := &dbdata.SettingSms{}
	a.setOtherGet(data, w)
}

func (a *Api) SetOtherSmsEdit(w http.ResponseWriter, r *http.Request) {
	data := &dbdata.SettingSms{}
	a.setOtherEdit(data, w, r)
	a.DB.AdminLogs.AdminLog("系统设置", "短信配置", "修改了短信配置", r.RemoteAddr)
}

func (a *Api) SetPortalBrand(w http.ResponseWriter, r *http.Request) {
	data := &dbdata.SettingPortalBrand{}
	a.setOtherGet(data, w)
}

func (a *Api) SetPortalBrandEdit(w http.ResponseWriter, r *http.Request) {
	data := &dbdata.SettingPortalBrand{}
	a.setOtherEdit(data, w, r)
	a.DB.AdminLogs.AdminLog("系统设置", "品牌展示", "修改了品牌展示配置", r.RemoteAddr)
}
func (a *Api) SetPortalDashboard(w http.ResponseWriter, r *http.Request) {
	data := &dbdata.SettingPortalDashboard{}
	err := a.DB.Settings.Get(data)
	if err != nil {
		if !utils.CheckErrNotFound(err) {
			RespError(w, RespInternalErr, err)
			return
		}
		// 初始化默认值
		data.ClientDownloadHtml = base.DefaultDownloadHtml
	}
	RespSuccess(w, data)
}

func (a *Api) SetPortalDashboardEdit(w http.ResponseWriter, r *http.Request) {
	data := &dbdata.SettingPortalDashboard{}
	a.setOtherEdit(data, w, r)
	a.DB.AdminLogs.AdminLog("系统设置", "门户首页", "修改了门户首页配置", r.RemoteAddr)
}

func (a *Api) SetOtherSmsTest(w http.ResponseWriter, r *http.Request) {

	var req struct {
		Phone string `json:"phone"`
	}
	if err := readJSON(w, r, 1<<21, &req); err != nil {
		return
	}
	if req.Phone == "" {
		RespError(w, RespParamErr, errors.New("手机号不能为空"))
		return
	}

	smsCfg := &dbdata.SettingSms{}
	if err := a.DB.Settings.Get(smsCfg); err != nil {
		RespError(w, RespInternalErr, errors.New("短信配置未找到"))
		return
	}
	if smsCfg.Provider == "" {
		RespError(w, RespParamErr, errors.New("短信服务未启用"))
		return
	}

	if err := notify.SendSmsTest(dbdata.ToSmsConfig(smsCfg), req.Phone); err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	RespSuccess(w, "短信发送成功")
}

// 返回品牌展示配置，供管理后台侧边栏与登录页直接加载
func (a *Api) AdminPortalLoginConfig(w http.ResponseWriter, r *http.Request) {
	brand := dbdata.SettingPortalBrand{}
	// 品牌配置缺失时用零值
	_ = a.DB.Settings.Get(&brand)
	RespSuccess(w, map[string]any{
		"title":   brand.Title,
		"logo":    brand.Logo,
		"favicon": brand.Favicon,
		"desc":    brand.Desc,
		"footer":  brand.Footer,
	})
}
