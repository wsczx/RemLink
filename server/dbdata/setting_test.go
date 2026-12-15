package dbdata

import "testing"

func TestPublicSettingWritesRejectReservedTypes(t *testing.T) {
	preIpData(t)
	defer closeIpdata()

	if err := Settings.Save(&SettingTLSCert{}); err == nil {
		t.Fatal("expected generic Save to reject SettingTLSCert")
	}
	if err := Settings.Save(&SettingTLSCertWild{}); err == nil {
		t.Fatal("expected generic Save to reject SettingTLSCertWild")
	}
	if err := Settings.Save(&SettingClientCA{}); err == nil {
		t.Fatal("expected generic Save to reject SettingClientCA")
	}
	if err := Settings.Save(&SettingServerConfig{}); err == nil {
		t.Fatal("expected generic Save to reject SettingServerConfig")
	}
}
