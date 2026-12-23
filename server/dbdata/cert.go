package dbdata

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/wsczx/remlink/pkg/utils"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns/alidns"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/providers/dns/tencentcloud"
	"github.com/go-acme/lego/v4/registration"
	"github.com/pion/dtls/v3/pkg/crypto/selfsign"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/security"
)

// 返回当前主证书的 SHA1 指纹，尚未加载证书时返回空串
func (st *Certs) MainCertHash() string {
	if st == nil {
		return ""
	}
	if h, ok := st.mainCertHash.Load().(string); ok && h != "" {
		return h
	}
	// 指纹未登记时从 default 证书算，避免认证 XML 的 server-cert-hash 下发空值
	st.ntcMux.RLock()
	cert, ok := st.nameToCertificate["default"]
	st.ntcMux.RUnlock()
	if !ok || cert == nil || len(cert.Certificate) == 0 {
		return ""
	}
	h := sha1.Sum(cert.Certificate[0])
	return strings.ToUpper(hex.EncodeToString(h[:]))
}

type SettingLetsEncrypt struct {
	Domain      string `json:"domain"`
	Legomail    string `json:"legomail"`
	Name        string `json:"name"`
	Renew       bool   `json:"renew"`
	DNSResolver string `json:"dnsResolver"` // 自定义 DNS 服务器，多个用逗号分隔，留空使用默认
	DNSProvider
}

type DNSProvider struct {
	AliYun struct {
		APIKey    string                   `json:"apiKey"`
		SecretKey security.EncryptedString `json:"secretKey"`
	} `json:"aliyun"`

	TXCloud struct {
		SecretID  string                   `json:"secretId"`
		SecretKey security.EncryptedString `json:"secretKey"`
	} `json:"txcloud"`
	CfCloud struct {
		AuthToken security.EncryptedString `json:"authToken"`
	} `json:"cfcloud"`
}

type LegoUserData struct {
	Email        string                   `json:"email"`
	Registration *registration.Resource   `json:"registration"`
	Key          security.EncryptedString `json:"key"`
}

type LegoUser struct {
	Email        string
	Registration *registration.Resource
	Key          *ecdsa.PrivateKey
}

type LeGoClient struct {
	mutex  sync.Mutex
	Client *lego.Client
	Cert   *certificate.Resource
	db     *DB
	LegoUserData
}

func NewLeGoClient(db *DB) *LeGoClient {
	return &LeGoClient{db: db}
}

func (u *LegoUser) GetEmail() string {
	return u.Email
}

func (u LegoUser) GetRegistration() *registration.Resource {
	return u.Registration
}

func (u *LegoUser) GetPrivateKey() crypto.PrivateKey {
	return u.Key
}

func (c *LeGoClient) SaveUserData(u *LegoUser) error {
	key, err := x509.MarshalECPrivateKey(u.Key)
	if err != nil {
		return err
	}
	c.Email = u.Email
	c.Registration = u.Registration
	c.Key = security.EncryptedString(base64.StdEncoding.EncodeToString(key))
	return c.db.Settings.Save(&c.LegoUserData)
}

func (c *LeGoClient) GetUserData(d *SettingLetsEncrypt) (*LegoUser, error) {
	if err := c.db.Settings.Get(&c.LegoUserData); err != nil {
		if utils.CheckErrNotFound(err) {
			if saveErr := c.db.Settings.Save(&c.LegoUserData); saveErr != nil {
				base.Warn("创建默认 LegoUser 配置失败:", saveErr)
			}
		} else {
			return nil, err
		}
	}
	if c.Email != "" {
		der, err := base64.StdEncoding.DecodeString(string(c.Key))
		if err != nil {
			return nil, fmt.Errorf("LegoUserData.Key base64 解码失败（数据可能损坏）: %w", err)
		}
		key, err := x509.ParseECPrivateKey(der)
		if err != nil {
			return nil, fmt.Errorf("LegoUserData.Key 解析失败: %w", err)
		}
		return &LegoUser{
			Email:        c.Email,
			Registration: c.Registration,
			Key:          key,
		}, nil
	}
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &LegoUser{
		Email: d.Legomail,
		Key:   privateKey,
	}, nil
}

// 距过期不足 7 天则自动续期；slot 决定写回主证书还是泛域名证书，parse 注入对应证书的解析函数
func renewSingleCert(name string, slot bool, db *DB, config *SettingLetsEncrypt, parse func() (*tls.Certificate, *time.Time, error)) {
	cert, expireAt, err := parse()
	if err != nil {
		base.Error(err)
		return
	}
	if cert == nil {
		base.Info(fmt.Sprintf("未配置%s，跳过续期", name))
		return
	}
	if !expireAt.AddDate(0, 0, -7).Before(time.Now()) {
		base.Info(fmt.Sprintf("%s过期时间：%s", name, expireAt.Local().Format("2006-1-2 15:04:05")))
		return
	}
	if !config.Renew {
		return
	}
	client := NewLeGoClient(db)
	if err := client.NewClient(config); err != nil {
		base.Error(err)
		return
	}
	if err := client.RenewCert(slot); err != nil {
		base.Error(err)
		return
	}
	base.Info(fmt.Sprintf("%s续期成功", name))
}

func (c *LeGoClient) NewClient(l *SettingLetsEncrypt) error {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	legouser, err := c.GetUserData(l)
	if err != nil {
		return err
	}
	config := lego.NewConfig(legouser)
	config.CADirURL = lego.LEDirectoryProduction
	config.Certificate.KeyType = certcrypto.RSA2048

	client, err := lego.NewClient(config)
	if err != nil {
		return err
	}
	Provider, err := c.db.Certs.GetDNSProvider(l)
	if err != nil {
		return err
	}
	if l.DNSResolver != "" {
		servers := strings.Split(l.DNSResolver, ",")
		for i := range servers {
			servers[i] = strings.TrimSpace(servers[i])
		}
		if err := client.Challenge.SetDNS01Provider(Provider, dns01.AddRecursiveNameservers(servers)); err != nil {
			return err
		}
	} else {
		if err := client.Challenge.SetDNS01Provider(Provider, dns01.AddRecursiveNameservers([]string{"223.6.6.6", "223.5.5.5"})); err != nil {
			return err
		}
	}
	if legouser.Registration == nil {
		reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return err
		}
		legouser.Registration = reg
		c.SaveUserData(legouser)
	}
	c.Client = client
	return nil
}

func (c *LeGoClient) GetCert(domain string, wild bool) error {

	domains := []string{domain}

	if wild {
		domains = []string{"*." + domain}
	}
	certificates, err := c.Client.Certificate.Obtain(
		certificate.ObtainRequest{
			Domains: domains,
			Bundle:  true,
		})
	if err != nil {
		return err
	}
	c.Cert = certificates

	if err := c.SaveCert(wild); err != nil {
		return err
	}
	return nil
}

// wild=false 续期主证书（vpn 主域），wild=true 续期 WebVPN 泛域名证书（*.WebVpnDomain）
func (c *LeGoClient) RenewCert(wild bool) error {
	cert, key, err := loadStoredCert(wild, c.db.Settings)
	if err != nil {
		return err
	}
	if cert == "" || key == "" {
		return fmt.Errorf("证书内容为空，无法续期")
	}

	renewcert, err := c.Client.Certificate.RenewWithOptions(certificate.Resource{
		Certificate: []byte(cert),
		PrivateKey:  []byte(key),
	}, &certificate.RenewOptions{Bundle: true})
	if err != nil {
		return err
	}
	c.Cert = renewcert

	if err := c.SaveCert(wild); err != nil {
		return err
	}
	return nil
}

// 从数据库读取旧证书内容
func loadStoredCert(wild bool, settings *Settings) (cert, key string, err error) {
	if wild {
		tlsData := SettingTLSCertWild{}
		if err = settings.Get(&tlsData); err != nil {
			return
		}
		return tlsData.CertContent, string(tlsData.CertKeyContent), nil
	}
	tlsData := SettingTLSCert{}
	if err = settings.Get(&tlsData); err != nil {
		return
	}
	return tlsData.CertContent, string(tlsData.CertKeyContent), nil
}

// wild=false 存主证书，wild=true 存泛域名证书（WebVPN）
// 主证书通过 LoadCertificate 清旧映射并设为 default；泛域名证书只追加到 SAN 表（LoadCertificates 不清旧映射），
// 两者并存，不能互相覆盖
func (c *LeGoClient) SaveCert(wild bool) error {
	if wild {
		if err := c.db.Settings.SaveTLSCertWild(string(c.Cert.Certificate), string(c.Cert.PrivateKey)); err != nil {
			return fmt.Errorf("保存泛域名证书失败: %w", err)
		}
		if wildCert, _, err := ParseCertWild(c.db.Settings); err != nil {
			return err
		} else if wildCert != nil {
			c.db.Certs.LoadCertificates([]*tls.Certificate{wildCert})
		}
		return nil
	}

	if err := c.db.Settings.SaveTLSCert(string(c.Cert.Certificate), string(c.Cert.PrivateKey)); err != nil {
		return fmt.Errorf("保存TLS证书失败: %w", err)
	}
	if tlscert, _, err := ParseCert(c.db.Settings); err != nil {
		return err
	} else {
		c.db.Certs.LoadCertificate(tlscert)
	}
	return nil
}

func ParseCert(settings *Settings) (*tls.Certificate, *time.Time, error) {
	cert, err := tryLoadCert(settings)
	if err != nil {
		// 仅首次安装生成默认自签；已有证书加载失败不覆盖
		if !utils.CheckErrNotFound(err) {
			return nil, nil, fmt.Errorf("已配置证书加载失败（数据库证书未改动）: %w", err)
		}
		if e := PrivateCert(settings); e != nil {
			return nil, nil, e
		}
		cert, err = tryLoadCert(settings)
		if err != nil {
			return nil, nil, fmt.Errorf("证书重新生成后仍加载失败: %w", err)
		}
	}
	parseCert, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, nil, err
	}
	if isDefaultSelfSigned(parseCert) && !certCoversLocalIP(parseCert) {
		base.Warn("默认自签证书 SAN 未覆盖当前服务器 IP，IP 直连 WebAuth 可能报证书错误；请手动重新生成或导入包含该 IP 的证书")
	}
	return cert, &parseCert.NotAfter, nil
}

func isDefaultSelfSigned(cert *x509.Certificate) bool {
	if cert.SerialNumber == nil || cert.SerialNumber.Cmp(big.NewInt(1658)) != 0 {
		return false
	}
	cn := strings.ToLower(cert.Subject.CommonName)
	if cn != "remlink" && cn != "localhost" {
		return false
	}
	if !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return false
	}
	return cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

func certCoversLocalIP(cert *x509.Certificate) bool {
	have := make(map[string]bool, len(cert.IPAddresses))
	for _, ip := range cert.IPAddresses {
		have[ip.String()] = true
	}
	for _, ip := range localIPAddresses() {
		if !have[ip.String()] {
			return false
		}
	}
	return true
}

func tryLoadCert(settings *Settings) (*tls.Certificate, error) {
	tlsData := SettingTLSCert{}
	if err := settings.Get(&tlsData); err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair([]byte(tlsData.CertContent), []byte(string(tlsData.CertKeyContent)))
	if err != nil {
		return nil, err
	}
	return &cert, nil
}

// 加载 WebVPN 泛域名证书，不存在时返回 nil, nil, nil（不影响主证书）
func ParseCertWild(settings *Settings) (*tls.Certificate, *time.Time, error) {
	cert, err := tryLoadCertWild(settings)
	if err != nil {
		return nil, nil, err
	}
	if cert == nil {
		return nil, nil, nil
	}
	parseCert, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, nil, err
	}
	return cert, &parseCert.NotAfter, nil
}

func tryLoadCertWild(settings *Settings) (*tls.Certificate, error) {
	tlsData := SettingTLSCertWild{}
	if err := settings.Get(&tlsData); err != nil {
		if utils.CheckErrNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	if tlsData.CertContent == "" || tlsData.CertKeyContent == "" {
		return nil, nil
	}
	cert, err := tls.X509KeyPair([]byte(tlsData.CertContent), []byte(string(tlsData.CertKeyContent)))
	if err != nil {
		return nil, err
	}
	return &cert, nil
}

func PrivateCert(settings *Settings) error {

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	pub := &priv.PublicKey

	template := x509.Certificate{
		SerialNumber: big.NewInt(1658),
		Subject:      pkix.Name{CommonName: "remlink"},
		NotBefore:    time.Now(),
		// 自签默认证书有效期 10 年：过期重建会更换指纹，导致客户端重新弹证书确认
		NotAfter:              time.Now().Add(time.Hour * 24 * 3650),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		// 注入本机全部网卡 IP：未配置商业证书时，客户端使用 IP 直连也能通过 SAN 校验
		IPAddresses: localIPAddresses(),
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, pub, priv)
	if err != nil {
		return err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})

	if err := settings.SaveTLSCert(string(certPEM), string(keyPEM)); err != nil {
		return fmt.Errorf("保存证书到数据库失败: %w", err)
	}

	return nil
}

func loopbackAddresses() []net.IP {
	return []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
}

// 返回本机全部网卡的 IP 地址（含回环），供自签证书 SAN 使用
func localIPAddresses() []net.IP {
	ips := loopbackAddresses()
	if host, _, err := net.SplitHostPort(base.GetCfg().ServerAddr); err == nil {
		if ip := net.ParseIP(host); ip != nil && !ip.IsUnspecified() {
			ips = append(ips, ip)
		}
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ips
	}
	for _, addr := range addrs {
		if ipNet, ok := addr.(*net.IPNet); ok {
			ips = append(ips, ipNet.IP)
		}
	}
	return ips
}

func (st *Certs) getTempCertificate() (*tls.Certificate, error) {
	st.tempCertMux.Lock()
	defer st.tempCertMux.Unlock()
	if st.tempCert == nil {
		cert, err := selfsign.GenerateSelfSignedWithDNS("localhost")
		if err != nil {
			return nil, err
		}
		st.tempCert = &cert
	}
	return st.tempCert, nil
}

// Copy from tls.Config BuildNameToCertificate()
// setDefault=true 时该证书作为默认证书（default ），false 时仅按 SAN 注册
func (st *Certs) buildNameToCertificate(cert *tls.Certificate, setDefault bool) {
	st.ntcMux.Lock()
	defer st.ntcMux.Unlock()

	if setDefault {

		for k := range st.nameToCertificate {
			delete(st.nameToCertificate, k)
		}

		st.nameToCertificate["default"] = cert
		// 同步更新主证书指纹（SHA1），保证运行期更换证书后认证 XML 下发的指纹与实际证书一致
		h := sha1.New()
		h.Write(cert.Certificate[0])
		st.mainCertHash.Store(strings.ToUpper(hex.EncodeToString(h.Sum(nil))))
	}

	x509Cert, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return
	}
	startTime := x509Cert.NotBefore.String()
	expiredTime := x509Cert.NotAfter.String()
	if x509Cert.Subject.CommonName != "" && len(x509Cert.DNSNames) == 0 {
		commonName := x509Cert.Subject.CommonName
		base.Info("┏ Load Certificate: ", commonName)
		base.Info("┠╌╌ Start Time:     ", startTime)
		base.Info("┖╌╌ Expired Time:   ", expiredTime)
		st.nameToCertificate[commonName] = cert
	}
	for _, san := range x509Cert.DNSNames {
		base.Info("┏ Load Certificate: ", san)
		base.Info("┠╌╌ Start Time:     ", startTime)
		base.Info("┖╌╌ Expired Time:   ", expiredTime)
		st.nameToCertificate[san] = cert
	}
}

func (st *Certs) GetDNSProvider(l *SettingLetsEncrypt) (Provider challenge.Provider, err error) {
	switch l.Name {
	case "aliyun":
		if Provider, err = alidns.NewDNSProviderConfig(&alidns.Config{APIKey: l.DNSProvider.AliYun.APIKey, SecretKey: string(l.DNSProvider.AliYun.SecretKey), PropagationTimeout: 60 * time.Second, PollingInterval: 2 * time.Second, TTL: 600}); err != nil {
			return
		}
	case "txcloud":
		if Provider, err = tencentcloud.NewDNSProviderConfig(&tencentcloud.Config{SecretID: l.DNSProvider.TXCloud.SecretID, SecretKey: string(l.DNSProvider.TXCloud.SecretKey), PropagationTimeout: 60 * time.Second, PollingInterval: 2 * time.Second, TTL: 600}); err != nil {
			return
		}
	case "cfcloud":
		if Provider, err = cloudflare.NewDNSProviderConfig(&cloudflare.Config{AuthToken: string(l.DNSProvider.CfCloud.AuthToken), PropagationTimeout: 60 * time.Second, PollingInterval: 2 * time.Second, TTL: 600}); err != nil {
			return
		}
	default:
		return nil, fmt.Errorf("不支持的 DNS 提供商: %s", l.Name)
	}
	return
}

// 检查证书过期时间，若距过期不足 7 天则自动续期
func (st *Certs) CheckAndRenewCert() {
	config := &SettingLetsEncrypt{}
	if err := st.db.Settings.Get(config); err != nil {
		base.Error(err)
		return
	}
	parseCert := func() (*tls.Certificate, *time.Time, error) { return ParseCert(st.db.Settings) }
	parseCertWild := func() (*tls.Certificate, *time.Time, error) { return ParseCertWild(st.db.Settings) }
	renewSingleCert("主证书", false, st.db, config, parseCert)
	renewSingleCert("WebVPN 泛域名证书", true, st.db, config, parseCertWild)
}
func (st *Certs) GetCertificateBySNI(commonName string) (*tls.Certificate, error) {
	st.ntcMux.RLock()
	defer st.ntcMux.RUnlock()

	name := strings.ToLower(commonName)
	if cert, ok := st.nameToCertificate[name]; ok {
		return cert, nil
	}
	if len(name) > 0 {
		labels := strings.Split(name, ".")
		labels[0] = "*"
		wildcardName := strings.Join(labels, ".")
		if cert, ok := st.nameToCertificate[wildcardName]; ok {
			return cert, nil
		}
	}

	if cert, ok := st.nameToCertificate["default"]; ok {
		return cert, nil
	}

	return st.getTempCertificate()
}
func (st *Certs) LoadCertificate(cert *tls.Certificate) {
	st.buildNameToCertificate(cert, true)
}

// 注入多张证书到 SNI 表（不清旧映射，实现多证书并存）
// 用于 WebVPN 泛域名证书与主证书同时生效
func (st *Certs) LoadCertificates(certs []*tls.Certificate) {
	for _, c := range certs {
		if c != nil {
			st.buildNameToCertificate(c, false)
		}
	}
}
