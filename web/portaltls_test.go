// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testCertPEM(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})...)
}

func cnOf(t *testing.T, c *tls.Certificate) string {
	t.Helper()
	x, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return x.Subject.CommonName
}

// The followed file is served while it is there and parses; else tls_cert.
func TestFollowCert(t *testing.T) {
	fbPEM := testCertPEM(t, "fallback")
	fb, err := tls.X509KeyPair(fbPEM, fbPEM)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "tls-certificate.pem")
	f := newFollowCert(path, &fb)
	served := func() string {
		f.mu.Lock()
		f.checked = time.Time{}
		f.mu.Unlock()
		c, err := f.get(nil)
		if err != nil {
			t.Fatal(err)
		}
		return cnOf(t, c)
	}
	if cn := served(); cn != "fallback" {
		t.Errorf("no file: %s", cn)
	}
	if err := os.WriteFile(path, testCertPEM(t, "chosen"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cn := served(); cn != "chosen" {
		t.Errorf("file: %s", cn)
	}
	if err := os.WriteFile(path, []byte("garbage, longer than before to change the size................................................................................................................................................................................................................................................................................................................................................................"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cn := served(); cn != "chosen" {
		t.Errorf("bad file: %s", cn)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if cn := served(); cn != "fallback" {
		t.Errorf("removed: %s", cn)
	}
}
