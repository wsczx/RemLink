package dbdata

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/security"
)

func TestEnableEncryptionCoversWildCertAndOtpSecret(t *testing.T) {
	base.Test()
	setupUserAuthTest(t)
	db := testDB(t)

	// 用临时目录隔离密钥文件，避免影响其它用例
	dir := t.TempDir()
	t.Setenv("REMLINK_ENCRYPTION_KEY_DIR", dir)
	t.Cleanup(func() {
		_ = security.DeleteKey()
		security.SetDir(".")
	})

	// 预置明文数据：泛域名证书私钥 + 用户 OTP 密钥
	assert.NoError(t, db.Settings.save(&SettingTLSCertWild{CertKeyContent: "wild-private-key"}))
	assert.NoError(t, db.Users.Insert(&User{
		Username: "otp-user", Groups: []string{"g1"}, Status: 1,
		OtpSecret: security.EncryptedString("JBSWY3DPEHPK3PXP"),
	}))

	assert.NoError(t, security.GenerateKey())
	assert.True(t, security.IsEnabled())

	stats, err := db.Secrets.EnableEncryption()
	assert.NoError(t, err)
	assert.Equal(t, 1, stats["SettingTLSCertWild"])
	assert.Equal(t, 1, stats["User"])

	// 数据库中应为密文
	var wild Setting
	assert.NoError(t, db.Engine().Get("name", "SettingTLSCertWild", &wild))
	assert.Contains(t, string(wild.Data), security.Prefix())

	var raw struct {
		OtpSecret string `xorm:"otp_secret"`
	}
	_, err = db.Engine().Engine().SQL("SELECT otp_secret FROM user WHERE username = ?", "otp-user").Get(&raw)
	assert.NoError(t, err)
	assert.Contains(t, raw.OtpSecret, security.Prefix())

	// 业务读取应还原明文
	var got SettingTLSCertWild
	assert.NoError(t, db.Settings.Get(&got))
	assert.Equal(t, "wild-private-key", got.CertKeyContent.String())

	var u User
	assert.NoError(t, db.Users.GetByUsername("otp-user", &u))
	assert.Equal(t, "JBSWY3DPEHPK3PXP", u.OtpSecret.String())
	assert.True(t, db.Secrets.HasEncryptedData())
}

func TestDisableEncryptionRestoresWildCertAndOtpSecret(t *testing.T) {
	base.Test()
	setupUserAuthTest(t)
	db := testDB(t)

	dir := t.TempDir()
	t.Setenv("REMLINK_ENCRYPTION_KEY_DIR", dir)
	t.Cleanup(func() {
		_ = security.DeleteKey()
		security.SetDir(".")
	})

	assert.NoError(t, db.Settings.save(&SettingTLSCertWild{CertKeyContent: "wild-private-key"}))
	assert.NoError(t, db.Users.Insert(&User{
		Username: "otp-user", Groups: []string{"g1"}, Status: 1,
		OtpSecret: security.EncryptedString("JBSWY3DPEHPK3PXP"),
	}))
	assert.NoError(t, security.GenerateKey())
	_, err := db.Secrets.EnableEncryption()
	assert.NoError(t, err)

	_, warnings, err := db.Secrets.DisableEncryption()
	assert.NoError(t, err)
	assert.Empty(t, warnings)
	assert.False(t, security.IsEnabled())

	var got SettingTLSCertWild
	assert.NoError(t, db.Settings.Get(&got))
	assert.Equal(t, "wild-private-key", got.CertKeyContent.String())

	var u User
	assert.NoError(t, db.Users.GetByUsername("otp-user", &u))
	assert.Equal(t, "JBSWY3DPEHPK3PXP", u.OtpSecret.String())
	assert.False(t, db.Secrets.HasEncryptedData())
}
