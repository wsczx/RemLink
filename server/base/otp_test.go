package base

import "testing"

func TestValidateOTPSecret(t *testing.T) {
	valid := []string{
		"JBSWY3DPEHPK3PXP",
		"OLDSECRETJBSWY3DP",
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
	}
	for _, s := range valid {
		if err := ValidateOTPSecret(s); err != nil {
			t.Errorf("valid secret %q rejected: %v", s, err)
		}
	}
	invalid := []string{
		"",
		"short",
		"jbswy3dpehpk3pxp",         // 小写
		"OLD-SECRET-JBSWY3DP",      // 含连字符
		"00118239JBSWY3DPEHPK3P",   // 含 0/1/8/9
		"JBSWY3DPEHPK3PXP========", // 含 padding
	}
	for _, s := range invalid {
		if err := ValidateOTPSecret(s); err == nil {
			t.Errorf("invalid secret %q accepted", s)
		}
	}
}

func TestOTPAuthURIEncoding(t *testing.T) {
	uri := OTPAuthURI("XX公司VPN", "zhangsan@example.com", "JBSWY3DPEHPK3PXP")
	want := "otpauth://totp/XX%E5%85%AC%E5%8F%B8VPN:zhangsan@example.com?algorithm=SHA1&digits=6&issuer=XX%E5%85%AC%E5%8F%B8VPN&period=30&secret=JBSWY3DPEHPK3PXP"
	if uri != want {
		t.Fatalf("URI = %q, want %q", uri, want)
	}
	// 邮箱含空格应被路径编码
	uri = OTPAuthURI("Corp", "zhang san@example.com", "JBSWY3DPEHPK3PXP")
	if uri != "otpauth://totp/Corp:zhang%20san@example.com?algorithm=SHA1&digits=6&issuer=Corp&period=30&secret=JBSWY3DPEHPK3PXP" {
		t.Fatalf("URI with space = %q", uri)
	}
}
