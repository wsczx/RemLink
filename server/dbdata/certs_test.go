package dbdata

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wsczx/remlink/session"

	"github.com/pion/dtls/v3/pkg/crypto/selfsign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/security"
	"github.com/wsczx/remlink/pkg/utils"
)

func TestEscapeLike(t *testing.T) {
	tests := map[string]string{
		"plain":      "plain",
		"user_name":  `user\_name`,
		"100%_user":  `100\%\_user`,
		`path\value`: `path\\value`,
	}
	for input, want := range tests {
		t.Run(input, func(t *testing.T) {
			assert.Equal(t, want, utils.EscapeLike(input))
		})
	}
}

func TestGenerateClientCert(t *testing.T) {
	base.Test()
	ast := assert.New(t)
	req := require.New(t)

	preIpData(t)
	defer closeIpdata()

	err := testDB(t).Certs.GenerateClientCA()
	req.NoError(err, "生成客户端 CA 失败")

	dns := []ValData{{Val: "8.8.8.8"}}
	p := Policy{PolicyRules: session.PolicyRules{Name: "cert-test-policy", Status: 1, ClientDns: dns}}
	err = testDB(t).Policies.SetPolicy(&p)
	req.NoError(err)
	group := "cert-test-group"
	g := Group{Name: group, Status: 1, PolicyId: p.Id}
	err = testDB(t).Groups.SetGroup(&g)
	req.NoError(err)

	username := "cert-test-user"
	u := User{Username: username, Groups: []string{group}, Status: 1}
	err = testDB(t).Users.SetUser(&u)
	req.NoError(err)

	certData, err := testDB(t).Certs.GenerateClientCert(username, group, true, 3)
	req.NoError(err)
	req.NotNil(certData)
	ast.Equal(username, certData.Username)
	ast.Equal(group, certData.Groupname)
	ast.Equal(CertStatusActive, certData.Status)
	ast.NotEmpty(certData.Certificate)
	ast.NotEmpty(certData.PrivateKey)
	ast.NotEmpty(certData.SerialNumber)

	_, err = testDB(t).Certs.GenerateClientCert(username, group, true, 3)
	ast.NotNil(err)
	ast.Contains(err.Error(), "已存在证书")

	_, err = testDB(t).Certs.GenerateClientCert(username, "nonexistent-group", true, 3)
	ast.NotNil(err)
	ast.Contains(err.Error(), "不属于组")

	_, err = testDB(t).Certs.GenerateClientCert("nonexistent-user", group, true, 3)
	ast.NotNil(err)
	ast.Contains(err.Error(), "用户不存在")
}

func TestCertificateAuthFlow(t *testing.T) {
	base.Test()
	ast := assert.New(t)
	req := require.New(t)

	preIpData(t)
	defer closeIpdata()

	group := "auth-test-group"
	username := "auth-test-user"

	dns := []ValData{{Val: "8.8.8.8"}}
	pt := Policy{PolicyRules: session.PolicyRules{Name: "auth-test-policy", Status: 1, ClientDns: dns}}
	err := testDB(t).Policies.SetPolicy(&pt)
	req.NoError(err)
	g := Group{Name: group, Status: 1, PolicyId: pt.Id}
	err = testDB(t).Groups.SetGroup(&g)
	req.NoError(err)

	u := User{Username: username, Groups: []string{group}, Status: 1}
	err = testDB(t).Users.SetUser(&u)
	req.NoError(err)

	certData, err := testDB(t).Certs.GenerateClientCert(username, group, true, 3)
	req.NoError(err)
	req.NotNil(certData)

	cert, err := parseCertFromPEM(certData.Certificate)
	req.NoError(err)

	valid := testDB(t).Certs.ValidateClientCert(cert, "test-ID")
	ast.True(valid)

	err = testDB(t).Certs.UpdateStatus(certData, CertStatusDisabled)
	ast.Nil(err)
	deviceID := "test-device-id"
	valid = testDB(t).Certs.ValidateClientCert(cert, deviceID)
	ast.False(valid)
}

func TestValidateClientCert(t *testing.T) {
	base.Test()
	ast := assert.New(t)
	req := require.New(t)

	preIpData(t)
	defer closeIpdata()

	err := testDB(t).Certs.GenerateClientCA()
	req.NoError(err, "初始化客户端 CA 失败")

	dns := []ValData{{Val: "8.8.8.8"}}
	pt := Policy{PolicyRules: session.PolicyRules{Name: "cert-gen-test-policy", Status: 1, ClientDns: dns}}
	err = testDB(t).Policies.SetPolicy(&pt)
	req.NoError(err)
	group := "test-group"
	g := Group{Name: group, Status: 1, PolicyId: pt.Id}
	err = testDB(t).Groups.SetGroup(&g)
	req.NoError(err)

	username := "test-user"
	u := User{Username: username, Groups: []string{group}, Status: 1}
	err = testDB(t).Users.SetUser(&u)
	req.NoError(err)

	certData, err := testDB(t).Certs.GenerateClientCert(username, group, true, 3)
	req.NoError(err)
	req.NotNil(certData)
	ast.Equal(username, certData.Username)
	ast.Equal(group, certData.Groupname)

	cert, err := parseCertFromPEM(certData.Certificate)
	req.NoError(err)
	ast.Equal(username, cert.Subject.CommonName)
	ast.Equal(group, cert.Subject.OrganizationalUnit[0])

	deviceID := "test-device-id"
	valid := testDB(t).Certs.ValidateClientCert(cert, deviceID)
	ast.True(valid)

	cert.Subject.CommonName = "nonexistent-user"
	valid = testDB(t).Certs.ValidateClientCert(cert, deviceID)
	ast.False(valid)

	cert.Subject.CommonName = username
	u.Status = 0
	err = testDB(t).Users.SetUser(&u)
	ast.Nil(err)
	valid = testDB(t).Certs.ValidateClientCert(cert, deviceID)
	ast.False(valid)

	u.Status = 1
	err = testDB(t).Users.SetUser(&u)
	ast.Nil(err)

	cert.Subject.OrganizationalUnit[0] = "wrong-group"
	valid = testDB(t).Certs.ValidateClientCert(cert, deviceID)
	ast.False(valid)

	cert.Subject.OrganizationalUnit[0] = group
	certData.Status = CertStatusDisabled
	err = testDB(t).Certs.Save(certData)
	ast.Nil(err)
	valid = testDB(t).Certs.ValidateClientCert(cert, deviceID)
	ast.False(valid)
}

func parseCertFromPEM(certPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}
	return x509.ParseCertificate(block.Bytes)
}

func TestClientCertConcurrency(t *testing.T) {
	base.Test()
	ast := assert.New(t)
	req := require.New(t)

	preIpData(t)
	defer closeIpdata()

	req.NoError(testDB(t).Certs.GenerateClientCA())

	group := "test-group"
	username := "test-user"
	pt := Policy{PolicyRules: session.PolicyRules{Name: "maxdev-test-policy", Status: 1, ClientDns: []ValData{{Val: "8.8.8.8"}}}}
	err := testDB(t).Policies.SetPolicy(&pt)
	req.NoError(err)
	req.NoError(testDB(t).Groups.SetGroup(&Group{Name: group, Status: 1, PolicyId: pt.Id}))
	req.NoError(testDB(t).Users.SetUser(&User{Username: username, Groups: []string{group}, Status: 1}))

	maxDevices := 3
	certData, err := testDB(t).Certs.GenerateClientCert(username, group, true, maxDevices)
	req.NoError(err)
	req.NotNil(certData)
	cert, err := parseCertFromPEM(certData.Certificate)
	req.NoError(err)

	concurrentCount := 10
	var wg sync.WaitGroup
	successCount := int32(0)
	failCount := int32(0)

	for i := range concurrentCount {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			deviceID := fmt.Sprintf("device-%d", id)
			if testDB(t).Certs.ValidateClientCert(cert, deviceID) {
				atomic.AddInt32(&successCount, 1)
			} else {
				atomic.AddInt32(&failCount, 1)
			}
		}(i)
	}
	wg.Wait()

	ast.Condition(func() bool {
		return successCount <= int32(maxDevices)
	}, fmt.Sprintf("并发绑定成功的数量不应超过 MaxDevices，期望<= %d，实际 %d", maxDevices, successCount))

	latestCert, err := testDB(t).Certs.GetClientCert(username, group)
	req.NoError(err)
	ast.LessOrEqual(len(latestCert.DeviceId), maxDevices,
		fmt.Sprintf("数据库中绑定的设备数量不应超过最大值，期望<= %d", maxDevices))

	stopChan := make(chan struct{})
	stopped := make(chan struct{})
	wg.Add(2)

	go func() {
		defer wg.Done()
		defer close(stopped)
		for {
			select {
			case <-stopChan:
				return
			default:
				testDB(t).Certs.ValidateClientCert(cert, "device-0")
			}
		}
	}()

	go func() {
		defer wg.Done()
		time.Sleep(100 * time.Millisecond)
		close(stopChan)
		<-stopped
		currentCert, err := testDB(t).Certs.GetClientCert(username, group)
		if err != nil {
			t.Errorf("获取证书失败: %v", err)
			return
		}
		_ = testDB(t).Certs.Disable(currentCert)
	}()

	wg.Wait()

	finalCert, err := testDB(t).Certs.GetClientCert(username, group)
	req.NoError(err)
	ast.Equal(CertStatusDisabled, finalCert.GetStatus(), "证书应该已被禁用")
	ast.False(testDB(t).Certs.ValidateClientCert(cert, "device-0"), "证书禁用后，验证不应通过")
}

// 启动/换主证书必须经 LoadCertificate：既注册 default（IP 直连无 SNI 时返回主证书）
// 又登记认证 XML 下发的 SHA1 指纹。泛域名证书用 LoadCertificates 追加，不得清空二者
func TestMainCertLoadSetsDefaultAndHash(t *testing.T) {
	mainCert, err := selfsign.GenerateSelfSignedWithDNS("vpn.example.com")
	if err != nil {
		t.Fatal(err)
	}
	wildCert, err := selfsign.GenerateSelfSignedWithDNS("*.apps.example.com")
	if err != nil {
		t.Fatal(err)
	}

	certs := testDB(t).Certs
	// 保存实例状态，避免污染同包其它测试
	certs.ntcMux.Lock()
	saved := make(map[string]*tls.Certificate, len(certs.nameToCertificate))
	maps.Copy(saved, certs.nameToCertificate)
	certs.ntcMux.Unlock()
	savedHash := certs.MainCertHash()
	t.Cleanup(func() {
		certs.ntcMux.Lock()
		certs.nameToCertificate = saved
		certs.ntcMux.Unlock()
		certs.mainCertHash.Store(savedHash)
	})

	certs.LoadCertificate(&mainCert)

	want := sha1.Sum(mainCert.Certificate[0])
	if got := certs.MainCertHash(); got != strings.ToUpper(hex.EncodeToString(want[:])) {
		t.Fatalf("主证书指纹未登记: got %q", got)
	}
	// 任意未匹配的 SNI（含 IP 直连时的空 SNI）都应回落到主证书
	gotCert, err := testDB(t).Certs.GetCertificateBySNI("192.168.1.10")
	if err != nil {
		t.Fatal(err)
	}
	if gotCert != &mainCert {
		t.Fatal("default 未指向主证书，IP 直连会拿到随机临时证书")
	}

	// 追加泛域名证书后，default 与指纹保持不变
	testDB(t).Certs.LoadCertificates([]*tls.Certificate{&wildCert})
	if got := certs.MainCertHash(); got != strings.ToUpper(hex.EncodeToString(want[:])) {
		t.Fatalf("追加泛域名证书篡改了主证书指纹: got %q", got)
	}
	if c, err := testDB(t).Certs.GetCertificateBySNI("192.168.1.10"); err != nil || c != &mainCert {
		t.Fatal("追加泛域名证书后 default 不再是主证书")
	}
	if c, err := testDB(t).Certs.GetCertificateBySNI("app.apps.example.com"); err != nil || c != &wildCert {
		t.Fatal("泛域名证书未生效")
	}

	// 即使指纹登记环节被绕过，也应从 default 现算而非返回空串
	certs.mainCertHash.Store("")
	if got := certs.MainCertHash(); got != strings.ToUpper(hex.EncodeToString(want[:])) {
		t.Fatalf("兜底未生效，指纹为空会导致认证 XML 下发空值: got %q", got)
	}
}

// 自签默认证书的 SAN 应包含本机 IP，保证未配置商业证书时 IP 直连可通过 SAN 校验
func TestLocalIPAddresses(t *testing.T) {
	ips := localIPAddresses()
	if len(ips) < 2 {
		t.Fatalf("应至少包含 IPv4/IPv6 回环地址，实际 %d 个", len(ips))
	}
	foundV4, foundV6 := false, false
	for _, ip := range ips {
		switch ip.String() {
		case "127.0.0.1":
			foundV4 = true
		case "::1":
			foundV6 = true
		}
	}
	if !foundV4 || !foundV6 {
		t.Fatalf("回环地址缺失: v4=%v v6=%v", foundV4, foundV6)
	}
}

func TestParseCertKeepsLegacySelfSignedCertificate(t *testing.T) {
	preIpData(t)
	defer closeIpdata()

	settings := testDB(t).Settings
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	template := x509.Certificate{
		SerialNumber:          big.NewInt(1658),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	require.NoError(t, err)
	require.NoError(t, settings.SaveTLSCert(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))))

	cert, _, err := ParseCert(settings)
	require.NoError(t, err)
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	require.NoError(t, err)
	require.Empty(t, parsed.IPAddresses, "启动加载不得静默重建旧证书，避免客户端信任的指纹突变")
}

func TestParseCertKeepsUploadedCertificate(t *testing.T) {
	preIpData(t)
	defer closeIpdata()

	settings := testDB(t).Settings
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	template := x509.Certificate{
		SerialNumber:          big.NewInt(4242),
		Subject:               pkix.Name{CommonName: "uploaded.example.com"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"uploaded.example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	require.NoError(t, err)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	require.NoError(t, settings.SaveTLSCert(certPEM, keyPEM))

	cert, _, err := ParseCert(settings)
	require.NoError(t, err)
	require.Equal(t, "uploaded.example.com", cert.Leaf.Subject.CommonName)
}

func TestParseCertKeepsBrokenCertificate(t *testing.T) {
	preIpData(t)
	defer closeIpdata()

	settings := testDB(t).Settings
	// 证书与私钥不匹配，不得被自签覆盖
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	template := x509.Certificate{
		SerialNumber:          big.NewInt(4243),
		Subject:               pkix.Name{CommonName: "broken.example.com"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"broken.example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	require.NoError(t, err)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	wrongKeyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(otherKey)}))
	require.NoError(t, settings.SaveTLSCert(certPEM, wrongKeyPEM))

	_, _, err = ParseCert(settings)
	require.Error(t, err)

	// 原始证书未被覆盖
	got := &SettingTLSCert{}
	require.NoError(t, settings.Get(got))
	require.Equal(t, certPEM, got.CertContent)
	require.Equal(t, wrongKeyPEM, got.CertKeyContent.String())
}

func certRenewSetup(t *testing.T, prefix string) (string, string) {
	req := require.New(t)
	req.NoError(testDB(t).Certs.GenerateClientCA())
	req.NoError(testDB(t).Certs.LoadClientCA())

	pt := Policy{PolicyRules: session.PolicyRules{Name: prefix + "-policy", Status: 1, ClientDns: []ValData{{Val: "8.8.8.8"}}}}
	req.NoError(testDB(t).Policies.SetPolicy(&pt))
	group := prefix + "-group"
	req.NoError(testDB(t).Groups.SetGroup(&Group{Name: group, Status: 1, PolicyId: pt.Id}))
	username := prefix + "-user"
	req.NoError(testDB(t).Users.SetUser(&User{Username: username, Groups: []string{group}, Status: 1}))
	return username, group
}

func TestValidateClientCertNoOU(t *testing.T) {
	base.Test()
	req := require.New(t)
	preIpData(t)
	defer closeIpdata()

	username, _ := certRenewSetup(t, "noou")

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	req.NoError(err)
	tpl := x509.Certificate{
		SerialNumber: big.NewInt(99999),
		Subject:      pkix.Name{CommonName: username},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tpl, clientCACert, &key.PublicKey, clientCAKey)
	req.NoError(err)
	cert, err := x509.ParseCertificate(der)
	req.NoError(err)

	req.False(testDB(t).Certs.ValidateClientCert(cert, "device-1"))
}

func TestRenewClientCertKeepsState(t *testing.T) {
	base.Test()
	req := require.New(t)
	preIpData(t)
	defer closeIpdata()

	username, group := certRenewSetup(t, "renewkeep")
	old, err := testDB(t).Certs.GenerateClientCert(username, group, true, 3)
	req.NoError(err)
	cert, err := parseCertFromPEM(old.Certificate)
	req.NoError(err)
	req.True(testDB(t).Certs.ValidateClientCert(cert, "device-A"))

	renewed, err := testDB(t).Certs.RenewClientCert(username, group)
	req.NoError(err)
	req.Equal([]string{"device-A"}, renewed.DeviceId)

	renewedCert, err := parseCertFromPEM(renewed.Certificate)
	req.NoError(err)
	req.WithinDuration(renewedCert.NotAfter, renewed.NotAfter, time.Second)
}

func TestRenewClientCertRestoresOnFailure(t *testing.T) {
	base.Test()
	req := require.New(t)
	preIpData(t)
	defer closeIpdata()

	username, group := certRenewSetup(t, "renewfail")
	old, err := testDB(t).Certs.GenerateClientCert(username, group, false, 0)
	req.NoError(err)

	_, err = testDB(t).Certs.RenewClientCert(username, group, "invalid-csr")
	req.Error(err)

	restored, err := testDB(t).Certs.GetClientCert(username, group)
	req.NoError(err)
	req.Equal(old.Certificate, restored.Certificate)
}

func TestDeleteClientCertWhenEncrypted(t *testing.T) {
	base.Test()
	req := require.New(t)
	preIpData(t)
	defer closeIpdata()

	username, group := certRenewSetup(t, "delenc")
	_, err := testDB(t).Certs.GenerateClientCert(username, group, false, 0)
	req.NoError(err)

	// 模拟已有明文数据后开启加密并批量迁移
	dir := t.TempDir()
	t.Setenv("REMLINK_ENCRYPTION_KEY_DIR", dir)
	t.Cleanup(func() {
		_ = security.DeleteKey()
		security.SetDir(".")
	})
	req.NoError(security.GenerateKey())
	_, err = testDB(t).Secrets.EnableEncryption()
	req.NoError(err)

	cert, err := testDB(t).Certs.GetClientCert(username, group)
	req.NoError(err)
	req.NoError(testDB(t).Certs.Delete(cert))

	_, err = testDB(t).Certs.GetClientCert(username, group)
	req.Error(err, "加密开启后删除证书应真正移除记录")
}

func TestClientCARace(t *testing.T) {
	base.Test()
	req := require.New(t)
	preIpData(t)
	defer closeIpdata()

	req.NoError(testDB(t).Certs.GenerateClientCA())
	req.NoError(testDB(t).Certs.LoadClientCA())

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 100 {
			resetClientCA()
			_ = testDB(t).Certs.LoadClientCA()
		}
	}()
	go func() {
		defer wg.Done()
		for range 100 {
			_ = testDB(t).Certs.LoadClientCAPool()
		}
	}()
	wg.Wait()
}
