package base

import (
	"encoding/base32"
	"fmt"
	"net/url"
)

// 校验 OTP 密钥为合法 Base32（大写 A-Z、2-7，无填充），与 gotp 及主流验证器一致
func ValidateOTPSecret(secret string) error {
	if len(secret) < 16 || len(secret) > 64 {
		return fmt.Errorf("OTP 密钥长度须在 16-64 位之间")
	}
	if _, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret); err != nil {
		return fmt.Errorf("OTP 密钥须为大写 Base32（A-Z、2-7），不能含小写、0/1/8/9 或填充符")
	}
	return nil
}

// 生成标准 otpauth:// URI，label 按路径编码，query 规范编码并显式声明 TOTP 参数
func OTPAuthURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{}
	q.Set("issuer", issuer)
	q.Set("secret", secret)
	q.Set("period", "30")
	q.Set("digits", "6")
	q.Set("algorithm", "SHA1")
	return "otpauth://totp/" + label + "?" + q.Encode()
}
