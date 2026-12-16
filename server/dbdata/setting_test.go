package dbdata

import "testing"

func TestPublicSettingWritesRejectReservedTypes(t *testing.T) {
	preIpData(t)
	defer closeIpdata()

	if err := testDB(t).Settings.Save(&SettingTLSCert{}); err == nil {
		t.Fatal("expected generic Save to reject SettingTLSCert")
	}
	if err := testDB(t).Settings.Save(&SettingTLSCertWild{}); err == nil {
		t.Fatal("expected generic Save to reject SettingTLSCertWild")
	}
	if err := testDB(t).Settings.Save(&SettingClientCA{}); err == nil {
		t.Fatal("expected generic Save to reject SettingClientCA")
	}
	if err := testDB(t).Settings.Save(&SettingServerConfig{}); err == nil {
		t.Fatal("expected generic Save to reject SettingServerConfig")
	}
}
