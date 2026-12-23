package base

import "testing"

func TestCommandFlags(t *testing.T) {
	c := NewCommand()
	c.initCmd()

	for _, name := range []string{"version", "reset-admin-password", "disable-admin-otp", "enable-fakedns"} {
		if c.rootCmd.Flags().Lookup(name) == nil {
			t.Errorf("主命令缺少标志 %s", name)
		}
	}

	for _, cmd := range c.rootCmd.Commands() {
		if cmd.Name() != "tool" {
			continue
		}
		for _, name := range []string{"version", "secret", "passwd", "otp", "debug"} {
			if cmd.Flags().Lookup(name) == nil {
				t.Errorf("tool 子命令缺少标志 %s", name)
			}
		}
		return
	}
	t.Fatal("缺少 tool 子命令")
}

func TestOTPAuthURI(t *testing.T) {
	want := "otpauth://totp/remlink_admin:admin@remlink?algorithm=SHA1&digits=6&issuer=remlink_admin&period=30&secret=abc"
	if uri := otpAuthURI("abc"); uri != want {
		t.Fatalf("otpauth URI = %q, want %q", uri, want)
	}
}
