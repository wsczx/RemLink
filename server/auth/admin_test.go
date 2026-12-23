package auth

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wsczx/remlink/base"
	"github.com/xlzd/gotp"
)

func TestVerifyAdminOTPRejectsInvalidSecret(t *testing.T) {
	orig := *base.GetCfg()
	defer base.SetCfgForTest(&orig)

	for _, secret := range []string{"$AES256$AAAA", "not-base32!", "abc"} {
		base.SetCfgForTest(&base.ServerConfig{AdminUser: "admin", AdminOtp: secret})
		require.NotPanics(t, func() {
			require.Error(t, VerifyAdminOTP("123456"))
		})
	}
}

func TestVerifyAdminOTPValid(t *testing.T) {
	orig := *base.GetCfg()
	defer base.SetCfgForTest(&orig)

	secret := gotp.RandomSecret(32)
	base.SetCfgForTest(&base.ServerConfig{AdminUser: "admin", AdminOtp: secret})
	require.NoError(t, VerifyAdminOTP(gotp.NewDefaultTOTP(secret).Now()))
}
