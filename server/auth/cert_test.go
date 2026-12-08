package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func certAuthTestSources(trusted bool) *Sources {
	return &Sources{
		Users: &fakeUsers{users: map[string]LoginUser{
			"client": {
				Username:     "client",
				Status:       1,
				Type:         "local",
				PasswordHash: "",
				Groups:       []string{"g1"},
				OTPKey:       "",
				DisableOtp:   false,
				LimitTime:    nil,
			},
		}},
		Groups: &fakeGroups{
			profiles: map[string]json.RawMessage{
				"g1": json.RawMessage(`{"step":[{"type":"cert"}]}`),
			},
			enabled: map[string]bool{"g1": true},
		},
		Providers:    &fakeProviders{cfg: map[string]map[string]any{}},
		Certificates: &fakeCertificates{trusted: map[string]bool{"client:": trusted}},
	}
}

func makeCertPEM(cn, ou string) []byte {
	var ouSlice []string
	if ou != "" {
		ouSlice = []string{ou}
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn, OrganizationalUnit: ouSlice},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	// 自签证书，仅用于测试结构解析
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
}

func TestCertAuth_Name(t *testing.T) {
	assert.Equal(t, "cert", (&CertAuth{}).Name())
}

func TestCertAuth_NoCert(t *testing.T) {
	a := &CertAuth{}
	ctx := &Context{
		Sources: certAuthTestSources(true),
		Conn:    ConnInfo{GroupName: "g1"},
	}
	r, err := a.Authenticate(ctx)
	assert.Equal(t, StepFail, r)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "客户端未提供证书")
}

func TestCertAuth_NoOU(t *testing.T) {
	a := &CertAuth{}
	block, _ := pem.Decode(makeCertPEM("client", ""))
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	ctx := &Context{
		Sources: certAuthTestSources(true),
		Conn: ConnInfo{
			GroupName: "g1",
			TLS:       &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}},
		},
	}
	r, err := a.Authenticate(ctx)
	assert.Equal(t, StepFail, r)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "客户端证书缺少 OU 信息")
}

func TestCertAuth_GroupMismatch(t *testing.T) {
	a := &CertAuth{}
	block, _ := pem.Decode(makeCertPEM("client", "other"))
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	ctx := &Context{
		Sources: certAuthTestSources(true),
		Conn: ConnInfo{
			Username:  "client",
			GroupName: "g1",
			TLS:       &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}},
			DeviceID:  "",
		},
	}
	r, err := a.Authenticate(ctx)
	assert.Equal(t, StepFail, r)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "不一致")
}

func TestCertAuth_Untrusted(t *testing.T) {
	a := &CertAuth{}
	block, _ := pem.Decode(makeCertPEM("client", "g1"))
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	ctx := &Context{
		Sources: certAuthTestSources(false), // not trusted
		Conn: ConnInfo{
			Username:  "client",
			GroupName: "g1",
			TLS:       &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}},
			DeviceID:  "",
		},
	}
	r, err := a.Authenticate(ctx)
	assert.Equal(t, StepFail, r)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "客户端证书验证失败")
}

func TestCertAuth_Pass(t *testing.T) {
	a := &CertAuth{}
	block, _ := pem.Decode(makeCertPEM("client", "g1"))
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	ctx := &Context{
		Sources: certAuthTestSources(true),
		Conn: ConnInfo{
			Username:  "client",
			GroupName: "g1",
			TLS:       &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}},
			DeviceID:  "",
		},
	}
	r, err := a.Authenticate(ctx)
	assert.Equal(t, StepPass, r)
	assert.NoError(t, err)
	assert.NotNil(t, ctx.UserInfo)
	assert.Equal(t, "client", ctx.Identity)
}
