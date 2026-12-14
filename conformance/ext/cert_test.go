package ext_test

// Certificate identities (decision 0006 §11): a verified client certificate, matched by an
// identity's `certs`, signs a chisel-rs client in by the SSH `none` method, alone or with the
// identity's key. Every certificate is made per run (harness.NewClientCA,
// harness.NewSelfSignedClientCert), never kept in the repo.

import (
	"strings"
	"testing"
	"time"

	"github.com/jpillora/chisel/conformance/harness"
)

// The SPIFFE ID and DNS name the CA-issued certificates carry.
const (
	aliceURI = "spiffe://example.org/ns/prod/sa/alice"
	aliceDNS = "alice.clients.example.org"
)

// certServer starts a chisel-rs server on TLS (tls's server certificate) with --extended
// --identities ids, and flags (such as --tls-ca); its clients connect to https://localhost and
// trust that server certificate.
func certServer(t *testing.T, tls *harness.TLSCerts, ids map[string]harness.Identity, flags ...string) *harness.Server {
	t.Helper()
	f := harness.NewIdentitiesFile(t, ids)
	args := append([]string{"--identities", f.Path, "--tls-key", tls.ServerKey, "--tls-cert", tls.ServerCert}, flags...)
	return harness.StartServer(t, harness.Extended("rust", args...)...).At("https://localhost")
}

// withCert returns s with its clients presenting cert (chisel-rs clients when rust), trusting
// tls's server certificate, and flags.
func withCert(s *harness.Server, impl string, tls *harness.TLSCerts, cert harness.ClientCert, flags ...string) *harness.Server {
	return s.Via(harness.Extended(impl, cert.Args(append([]string{"--tls-ca", tls.ServerCert}, flags...)...)...)...)
}

// certOpened is the start of a server's Open line for a session of identity name signed in by
// cert, with match (" uri=…", " dns=…" or "") naming the SAN that bound it.
func certOpened(name string, cert harness.ClientCert, match string) string {
	return "Open (user=" + name + " cert=" + cert.Fingerprint + match + " addr="
}

// assertNoSession fails if s logged an Open line.
func assertNoSession(t *testing.T, s *harness.Server) {
	t.Helper()
	if strings.Contains(s.Logs(), "Open (") {
		t.Fatalf("a session opened:\n%s", s.Logs())
	}
}

// A certificate-only identity bound by a URI SAN signs in with the certificate alone, and the
// Open line names the certificate and the URI (T-MTLS-7).
func TestExtCertIdentitySignsInByURI(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	tls, ca := harness.NewTLSCerts(t), harness.NewClientCA(t)
	cert := ca.Issue(t, harness.ClientCertSpec{URIs: []string{aliceURI}})
	srv := certServer(t, tls, map[string]harness.Identity{
		"alice": {Certs: []harness.CertMatch{{URI: aliceURI}}, Remotes: []string{"*"}},
	}, "--tls-ca", ca.Cert)
	remote, local := echoRemote(t)
	c := harness.StartClient(t, withCert(srv, "rust", tls, cert), remote)
	harness.AssertRoundTrip(t, local)
	srv.WaitLog(t, certOpened("alice", cert, " uri="+aliceURI), identityWait)
	c.WaitLog(t, "Authenticated as identity alice (certificate "+cert.Fingerprint+")", identityWait)
}

// A DNS SAN binding signs in the same way, and the Open line names the DNS name.
func TestExtCertIdentitySignsInByDNS(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	tls, ca := harness.NewTLSCerts(t), harness.NewClientCA(t)
	cert := ca.Issue(t, harness.ClientCertSpec{DNS: []string{aliceDNS}})
	srv := certServer(t, tls, map[string]harness.Identity{
		"alice": {Certs: []harness.CertMatch{{DNS: aliceDNS}}, Remotes: []string{"*"}},
	}, "--tls-ca", ca.Cert)
	remote, local := echoRemote(t)
	harness.StartClient(t, withCert(srv, "rust", tls, cert), remote)
	harness.AssertRoundTrip(t, local)
	srv.WaitLog(t, certOpened("alice", cert, " dns="+aliceDNS), identityWait)
}

// bothFactors is an identity listing a key and a certificate, with the default `require`: both.
func bothFactors(key harness.ClientKey) map[string]harness.Identity {
	return map[string]harness.Identity{"alice": {
		Keys: []string{key.Public}, Certs: []harness.CertMatch{{URI: aliceURI}}, Remotes: []string{"*"},
	}}
}

// With both listed, the certificate and the key together sign in, and the Open line names both.
func TestExtCertBothFactorsSignIn(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	tls, ca, key := harness.NewTLSCerts(t), harness.NewClientCA(t), harness.NewClientKey(t)
	cert := ca.Issue(t, harness.ClientCertSpec{URIs: []string{aliceURI}})
	srv := certServer(t, tls, bothFactors(key), "--tls-ca", ca.Cert)
	remote, local := echoRemote(t)
	harness.StartClient(t, withCert(srv, "rust", tls, cert, "--identity", key.Path), remote)
	harness.AssertRoundTrip(t, local)
	srv.WaitLog(t, "Open (user=alice key="+key.Fingerprint+" cert="+cert.Fingerprint+" uri="+aliceURI+" addr=", identityWait)
}

// With both listed, the certificate alone is not enough.
func TestExtCertBothFactorsCertificateAloneIsRefused(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	tls, ca, key := harness.NewTLSCerts(t), harness.NewClientCA(t), harness.NewClientKey(t)
	cert := ca.Issue(t, harness.ClientCertSpec{URIs: []string{aliceURI}})
	srv := certServer(t, tls, bothFactors(key), "--tls-ca", ca.Cert)
	failsToConnect(t, withCert(srv, "rust", tls, cert))
	assertNoSession(t, srv)
}

// With both listed, the key alone is not enough: over a certificate that binds no identity
// (the server's mTLS gate still wants one), the key login is refused, and the server says why.
func TestExtCertBothFactorsKeyAloneIsRefused(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	tls, ca, key := harness.NewTLSCerts(t), harness.NewClientCA(t), harness.NewClientKey(t)
	unbound := ca.Issue(t, harness.ClientCertSpec{URIs: []string{"spiffe://example.org/ns/prod/sa/mallory"}})
	srv := certServer(t, tls, bothFactors(key), "--tls-ca", ca.Cert)
	failsToConnect(t, withCert(srv, "rust", tls, unbound, "--identity", key.Path))
	srv.WaitLog(t, "Login failed for key "+key.Fingerprint+" as identity alice: its client certificate does not bind it", identityWait)
	assertNoSession(t, srv)
}

// Pin mode (decision 0006 §11.6b): with no --tls-ca, a self-signed certificate an identity pins
// by fingerprint signs in.
func TestExtCertPinnedSelfSignedSignsIn(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	tls, cert := harness.NewTLSCerts(t), harness.NewSelfSignedClientCert(t)
	srv := certServer(t, tls, map[string]harness.Identity{
		"alice": {Certs: []harness.CertMatch{{Fingerprint: cert.Fingerprint}}, Remotes: []string{"*"}},
	})
	remote, local := echoRemote(t)
	harness.StartClient(t, withCert(srv, "rust", tls, cert), remote)
	harness.AssertRoundTrip(t, local)
	srv.WaitLog(t, certOpened("alice", cert, ""), identityWait)
}

// Pin mode: a self-signed certificate no identity pins fails the handshake.
func TestExtCertUnpinnedSelfSignedFailsTheHandshake(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	tls, pinned, stranger := harness.NewTLSCerts(t), harness.NewSelfSignedClientCert(t), harness.NewSelfSignedClientCert(t)
	srv := certServer(t, tls, map[string]harness.Identity{
		"alice": {Certs: []harness.CertMatch{{Fingerprint: pinned.Fingerprint}}, Remotes: []string{"*"}},
	})
	logs := failsToConnect(t, withCert(srv, "rust", tls, stranger))
	if strings.Contains(logs, "Connected") {
		t.Fatalf("the client got past the handshake:\n%s", logs)
	}
	assertNoSession(t, srv)
}

// A certificate past its notAfter fails the TLS handshake (B-544), whatever it binds.
func TestExtCertExpiredFailsTheHandshake(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	tls, ca := harness.NewTLSCerts(t), harness.NewClientCA(t)
	expired := ca.Issue(t, harness.ClientCertSpec{URIs: []string{aliceURI}, NotAfter: time.Now().Add(-time.Hour)})
	srv := certServer(t, tls, map[string]harness.Identity{
		"alice": {Certs: []harness.CertMatch{{URI: aliceURI}}, Remotes: []string{"*"}},
	}, "--tls-ca", ca.Cert)
	logs := failsToConnect(t, withCert(srv, "rust", tls, expired))
	if strings.Contains(logs, "Connected") {
		t.Fatalf("the client got past the handshake:\n%s", logs)
	}
	assertNoSession(t, srv)
}

// A Go client with --tls-cert and --auth against a chisel-rs server with certificate
// identities: the gate, then the password, as against Go chisel (decision 0006 §11.5), even
// though its certificate binds an identity (Go sends `none` under the --auth name, which is
// not that identity's).
func TestExtFallbackCertGoClientUsesPassword(t *testing.T) {
	harness.RequireCombo(t, "go", "rust")
	tls, ca := harness.NewTLSCerts(t), harness.NewClientCA(t)
	cert := ca.Issue(t, harness.ClientCertSpec{URIs: []string{aliceURI}})
	srv := certServer(t, tls, map[string]harness.Identity{
		"alice": {Certs: []harness.CertMatch{{URI: aliceURI}}, Remotes: []string{"*"}},
	}, "--tls-ca", ca.Cert, "--authfile", harness.WriteAuthFile(t, "bob", "pass-b", ""))
	remote, local := echoRemote(t)
	harness.StartClient(t, withCert(srv, "go", tls, cert, "--auth", "bob:pass-b"), remote)
	harness.AssertRoundTrip(t, local)
	srv.WaitLog(t, "Open (user=bob addr=", identityWait)
}
