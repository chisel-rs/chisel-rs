package harness

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// ClientKey is a chisel-rs client key (decision 0006 §1): an unencrypted OpenSSH ed25519
// private key file, as `ssh-keygen -t ed25519` writes it, made fresh for each test.
type ClientKey struct {
	Path        string // the private key file, mode 0600, for --identity
	Public      string // its authorized_keys line, for an identities file
	Fingerprint string // SHA256:…, as ssh-keygen -lf and chisel-rs's logs print it
}

// NewClientKey generates a client key pair in the test's temp dir.
func NewClientKey(t testing.TB) ClientKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "chisel-rs test key")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return ClientKey{
		Path:        path,
		Public:      strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " test@chisel-rs",
		Fingerprint: ssh.FingerprintSHA256(sshPub),
	}
}

// Identity is one entry of a server's identities file (decision 0006 §2).
type Identity struct {
	Keys []string `json:"keys,omitempty"`
	// Certs are the client certificates that authenticate as the identity (decision 0006
	// §11.1), each with exactly one matcher.
	Certs []CertMatch `json:"certs,omitempty"`
	// Require is "any" to accept a key or a certificate when both are listed (§11.2); empty
	// needs both.
	Require string     `json:"require,omitempty"`
	Remotes []string   `json:"remotes,omitempty"`
	VPN     *VPNPolicy `json:"vpn,omitempty"`
	// Mappings is the identity's dynamic-mappings policy (decision 0011 §3), as JSON: a
	// map or a struct with max, forward and reverse. Nil: no permission.
	Mappings any `json:"mappings,omitempty"`
}

// CertMatch is one `certs` entry: exactly one of its fields is set.
type CertMatch struct {
	URI         string `json:"uri,omitempty"`
	DNS         string `json:"dns,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	SPKI        string `json:"spki,omitempty"`
}

// VPNPolicy is an identity's `vpn` entry (decision 0007 §7): the prefixes its VPN flows and
// packets may reach, and (decision 0013 §3) the networks it may offer.
type VPNPolicy struct {
	Allow []string    `json:"allow,omitempty"`
	Offer []OfferRule `json:"offer,omitempty"`
}

// OfferRule is one network an identity may offer: a CIDR and optional ports and protocol.
type OfferRule struct {
	To    string `json:"to"`
	Ports string `json:"ports,omitempty"`
	Proto string `json:"proto,omitempty"`
	// Domains are the DNS suffixes the identity may claim for the offer (0013 §15.1).
	Domains []string `json:"domains,omitempty"`
}

// IdentitiesFile is a server's --identities file.
type IdentitiesFile struct {
	Path string
}

// NewIdentitiesFile writes ids to a new identities file in its own directory.
func NewIdentitiesFile(t testing.TB, ids map[string]Identity) *IdentitiesFile {
	t.Helper()
	f := &IdentitiesFile{Path: filepath.Join(t.TempDir(), "identities.json")}
	f.Write(t, ids)
	return f
}

// Write replaces the file's content with ids in one step (a rename), so a server watching it
// reloads a complete file, never a half-written one.
func (f *IdentitiesFile) Write(t testing.TB, ids map[string]Identity) {
	t.Helper()
	b, err := json.Marshal(ids)
	if err != nil {
		t.Fatal(err)
	}
	tmp := f.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, f.Path); err != nil {
		t.Fatal(err)
	}
}
