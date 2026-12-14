package harness

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TLSCerts is a set of PEM files generated for one test (the equivalent of
// the original e2e cert_utils_test.go). Paths live in t.TempDir().
type TLSCerts struct {
	// Self-signed server certificate for localhost, 0.0.0.0 and 127.0.0.1.
	ServerCert, ServerKey string
	// Self-signed client-auth certificate.
	ClientCert, ClientKey string
	// A second client-auth certificate, never trusted by any server CA.
	UntrustedClientCert, UntrustedClientKey string
	// A directory containing only ClientCert (for a directory --tls-ca).
	ClientCertDir string
	// An unrelated self-signed certificate, for wrong-CA cases.
	OtherCert string
	// A CA and a localhost server leaf signed by it.
	RootCA, LeafCert, LeafKey string
}

// ClientAuthArgs returns extra followed by the client mTLS flags.
func (c *TLSCerts) ClientAuthArgs(extra ...string) []string {
	return append(extra, "--tls-cert", c.ClientCert, "--tls-key", c.ClientKey)
}

// UntrustedClientAuthArgs is ClientAuthArgs with the untrusted client cert.
func (c *TLSCerts) UntrustedClientAuthArgs(extra ...string) []string {
	return append(extra, "--tls-cert", c.UntrustedClientCert, "--tls-key", c.UntrustedClientKey)
}

// NewTLSCerts generates a fresh set of certificates.
func NewTLSCerts(t testing.TB) *TLSCerts {
	t.Helper()
	dir := t.TempDir()
	c := &TLSCerts{}
	server := []string{"0.0.0.0", "127.0.0.1", "localhost"}

	srv := newCert(t, certSpec{hosts: server, usage: x509.ExtKeyUsageServerAuth})
	c.ServerCert, c.ServerKey = srv.write(t, dir, "server")

	cli := newCert(t, certSpec{usage: x509.ExtKeyUsageClientAuth})
	c.ClientCert, c.ClientKey = cli.write(t, dir, "client")
	untrusted := newCert(t, certSpec{usage: x509.ExtKeyUsageClientAuth})
	c.UntrustedClientCert, c.UntrustedClientKey = untrusted.write(t, dir, "untrusted-client")
	c.ClientCertDir = filepath.Join(dir, "client-ca")
	if err := os.Mkdir(c.ClientCertDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cli.writeCert(t, filepath.Join(c.ClientCertDir, "client.crt"))

	c.OtherCert, _ = newCert(t, certSpec{hosts: server, usage: x509.ExtKeyUsageServerAuth}).write(t, dir, "other")

	root := newCert(t, certSpec{isCA: true})
	c.RootCA, _ = root.write(t, dir, "root")
	leaf := newCert(t, certSpec{hosts: server, usage: x509.ExtKeyUsageServerAuth, parent: root})
	c.LeafCert, c.LeafKey = leaf.write(t, dir, "leaf")
	return c
}

type certSpec struct {
	hosts  []string
	uris   []string
	usage  x509.ExtKeyUsage
	isCA   bool
	parent *certPair // nil: self-signed
	// notAfter is the end of validity; zero: a day from now.
	notAfter time.Time
}

type certPair struct {
	cert *x509.Certificate
	der  []byte
	key  *ecdsa.PrivateKey
}

func newCert(t testing.TB, s certSpec) *certPair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{"Chisel"}, CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	if !s.notAfter.IsZero() {
		tpl.NotBefore, tpl.NotAfter = s.notAfter.Add(-time.Hour), s.notAfter
	}
	for _, u := range s.uris {
		parsed, err := url.Parse(u)
		if err != nil {
			t.Fatalf("certificate URI %q: %v", u, err)
		}
		tpl.URIs = append(tpl.URIs, parsed)
	}
	if !s.isCA {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{s.usage}
	} else {
		tpl.IsCA = true
		tpl.KeyUsage |= x509.KeyUsageCertSign
	}
	for _, h := range s.hosts {
		if ip := net.ParseIP(h); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, h)
		}
	}
	parent, signer := tpl, key
	if s.parent != nil {
		parent, signer = s.parent.cert, s.parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &certPair{cert: cert, der: der, key: key}
}

// write stores <name>.crt and <name>.key in dir and returns their paths.
func (c *certPair) write(t testing.TB, dir, name string) (certPath, keyPath string) {
	t.Helper()
	certPath = filepath.Join(dir, name+".crt")
	keyPath = filepath.Join(dir, name+".key")
	c.writeCert(t, certPath)
	der, err := x509.MarshalPKCS8PrivateKey(c.key)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, keyPath, "PRIVATE KEY", der)
	return certPath, keyPath
}

func (c *certPair) writeCert(t testing.TB, path string) {
	t.Helper()
	writePEM(t, path, "CERTIFICATE", c.der)
}

func writePEM(t testing.TB, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// NewServerCert generates a self-signed server certificate valid only for
// hosts (DNS names or IPs) and returns its cert and key paths. Unlike
// NewTLSCerts' server cert it does not cover localhost or 127.0.0.1, so a
// client must present one of hosts as its TLS server name to verify it.
func NewServerCert(t testing.TB, hosts ...string) (certPath, keyPath string) {
	t.Helper()
	return newCert(t, certSpec{hosts: hosts, usage: x509.ExtKeyUsageServerAuth}).write(t, t.TempDir(), "named")
}

// ClientCA is a CA made for one test that issues client certificates, for a server's
// --tls-ca and the identities that bind its certificates (decision 0006 §11).
type ClientCA struct {
	Cert string // the CA certificate, for --tls-ca
	pair *certPair
	dir  string
}

// ClientCert is a client certificate and its key, for --tls-cert and --tls-key.
type ClientCert struct {
	Cert, Key string
	// Fingerprint is SHA256:<base64> of its DER, as an identity's `fingerprint` pin and the
	// server's Open line print it.
	Fingerprint string
}

// Args returns extra followed by the client flags presenting this certificate.
func (c ClientCert) Args(extra ...string) []string {
	return append(extra, "--tls-cert", c.Cert, "--tls-key", c.Key)
}

// ClientCertSpec says what a client certificate carries.
type ClientCertSpec struct {
	URIs []string // URI SANs, such as a SPIFFE ID
	DNS  []string // DNS SANs
	// NotAfter is the end of its validity; zero: a day from now. A time in the past makes an
	// expired certificate.
	NotAfter time.Time
}

// NewClientCA makes a CA in the test's temp dir.
func NewClientCA(t testing.TB) *ClientCA {
	t.Helper()
	dir := t.TempDir()
	pair := newCert(t, certSpec{isCA: true})
	cert, _ := pair.write(t, dir, "client-ca")
	return &ClientCA{Cert: cert, pair: pair, dir: dir}
}

// Issue makes a clientAuth certificate signed by the CA.
func (ca *ClientCA) Issue(t testing.TB, spec ClientCertSpec) ClientCert {
	t.Helper()
	return issueClientCert(t, ca.dir, certSpec{
		hosts: spec.DNS, uris: spec.URIs, usage: x509.ExtKeyUsageClientAuth,
		parent: ca.pair, notAfter: spec.NotAfter,
	})
}

// NewSelfSignedClientCert makes a self-signed clientAuth certificate, the kind an identity
// pins by fingerprint with no CA (decision 0006 §11.6b).
func NewSelfSignedClientCert(t testing.TB) ClientCert {
	t.Helper()
	return issueClientCert(t, t.TempDir(), certSpec{usage: x509.ExtKeyUsageClientAuth})
}

func issueClientCert(t testing.TB, dir string, spec certSpec) ClientCert {
	t.Helper()
	pair := newCert(t, spec)
	f, err := os.CreateTemp(dir, "client-*")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	cert, key := pair.write(t, dir, filepath.Base(f.Name()))
	sum := sha256.Sum256(pair.der)
	return ClientCert{Cert: cert, Key: key, Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])}
}
