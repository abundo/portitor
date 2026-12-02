// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package radius

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"
)

func testCertificate(t *testing.T) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "vpn.example.org"},
		DNSNames: []string{"vpn.example.org"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// ttlsPeer is charon and the client: TLS records in EAP-TTLS responses,
// through the server, in fragments both ways.
type ttlsPeer struct {
	t      *testing.T
	s      *Server
	id     byte // the last request's
	auth   byte
	state  []byte
	in     []byte // the server's data not yet read
	out    []byte // the client's data not yet sent
	last   packet // the final answer
	frags  int    // fragments received
	closed bool
}

// ttlsAuth makes each login's packets differ from the others', which the
// server would take as retransmits.
var ttlsAuth byte

func (p *ttlsPeer) send(e []byte) packet {
	p.auth++
	req := request(p.auth, p.auth, e, p.state)
	r := checkResponse(p.t, req, p.s.Handle(p.t.Context(), req))
	p.state = r.value(attrState)
	if r.code != codeAccessChallenge {
		p.last, p.closed = r, true
		return r
	}
	e = r.eap()
	if e[4] != eapTTLS && e[4] != eapGTC {
		p.t.Fatalf("type %d", e[4])
	}
	p.id = e[1]
	return r
}

// flush sends the client's data in fragments, then reads the server's
// answer, acknowledging its fragments.
func (p *ttlsPeer) flush() {
	data := p.out
	p.out = nil
	first := true
	for {
		n := min(len(data), 300)
		flags := byte(0)
		hdr := []byte{}
		if n < len(data) {
			flags |= ttlsMore
			if first {
				flags |= ttlsLength
				hdr = binary.BigEndian.AppendUint32(hdr, uint32(len(data)))
			}
		}
		first = false
		r := p.send(eapPacket(eapResponse, p.id, eapTTLS, append(append([]byte{flags}, hdr...), data[:n]...)))
		data = data[n:]
		if p.closed {
			return
		}
		if len(data) == 0 {
			p.read(r)
			return
		}
		if e := r.eap(); len(e) != 6 {
			p.t.Fatalf("no acknowledgment: %v", e)
		}
	}
}

func (p *ttlsPeer) read(r packet) {
	for {
		e := r.eap()
		flags, data := e[5], e[6:]
		if flags&ttlsLength != 0 {
			data = data[4:]
		}
		p.in = append(p.in, data...)
		p.frags++
		if flags&ttlsMore == 0 {
			return
		}
		r = p.send(eapPacket(eapResponse, p.id, eapTTLS, []byte{0}))
	}
}

func (p *ttlsPeer) Read(b []byte) (int, error) {
	if len(p.in) == 0 {
		if p.closed {
			return 0, net.ErrClosed
		}
		p.flush()
		if len(p.in) == 0 {
			return 0, net.ErrClosed
		}
	}
	n := copy(b, p.in)
	p.in = p.in[n:]
	return n, nil
}

func (p *ttlsPeer) Write(b []byte) (int, error) { p.out = append(p.out, b...); return len(b), nil }
func (p *ttlsPeer) Close() error                { return nil }
func (p *ttlsPeer) LocalAddr() net.Addr         { return ttlsAddr{} }
func (p *ttlsPeer) RemoteAddr() net.Addr        { return ttlsAddr{} }
func (p *ttlsPeer) SetDeadline(time.Time) error { return nil }
func (p *ttlsPeer) SetReadDeadline(time.Time) error {
	return nil
}
func (p *ttlsPeer) SetWriteDeadline(time.Time) error { return nil }

func avp(code uint32, val []byte) []byte {
	b := binary.BigEndian.AppendUint32(nil, code)
	l := 8 + len(val)
	b = append(b, 0x40, byte(l>>16), byte(l>>8), byte(l))
	b = append(b, val...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// ttlsLogin logs in as user (the outer identity alice) with password.
func ttlsLogin(t *testing.T, s *Server, user, password string) (packet, []byte, int) {
	t.Helper()
	ttlsAuth += 60
	p := &ttlsPeer{t: t, s: s, auth: ttlsAuth}
	// The server offers GTC; the client wants TTLS.
	r := p.send(eapPacket(eapResponse, 7, eapIdentity, []byte("alice")))
	if e := r.eap(); e[4] != eapGTC {
		t.Fatalf("offered %d", e[4])
	}
	p.auth++
	req := request(p.auth, p.auth, eapPacket(eapResponse, 8, eapNak, []byte{eapTTLS}), p.state)
	r = checkResponse(t, req, s.Handle(t.Context(), req))
	p.state = r.value(attrState)
	if e := r.eap(); r.code != codeAccessChallenge || e[4] != eapTTLS || e[5] != ttlsStart {
		t.Fatalf("start: %d %v", r.code, e)
	}
	p.id = r.eap()[1]
	tc := tls.Client(p, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12})
	if err := tc.HandshakeContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := tc.Write(append(avp(avpUserName, []byte(user)), avp(avpUserPassword, append([]byte(password), 0, 0, 0))...)); err != nil {
		t.Fatal(err)
	}
	p.flush()
	if !p.closed {
		t.Fatal("no answer")
	}
	st := tc.ConnectionState()
	msk, err := st.ExportKeyingMaterial("ttls keying material", nil, 64)
	if err != nil {
		t.Fatal(err)
	}
	return p.last, msk, p.frags
}

func TestTTLS(t *testing.T) {
	cert := testCertificate(t)
	// A chain long enough to need several fragments.
	big := *cert
	for range 3 {
		big.Certificate = append(big.Certificate, cert.Certificate[0])
	}
	s := NewServer(secret, Methods{
		Check: func(_ context.Context, user, password string) error {
			if user == "alice" && password == "right password" {
				return nil
			}
			return errors.New("no")
		},
		Certificate: func() (*tls.Certificate, error) { return &big, nil },
	})
	p, msk, frags := ttlsLogin(t, s, "alice", "right password")
	if p.code != codeAccessAccept || p.eap()[0] != eapSuccess {
		t.Fatalf("accept: %d %v", p.code, p.eap())
	}
	if frags < 3 {
		t.Errorf("%d fragments", frags)
	}
	auth := bytes.Repeat([]byte{p.id}, 16) // request()'s authenticator: its id
	recv := decryptMPPE(t, vsa(p, msMPPERecvKey), []byte(secret), auth)
	send := decryptMPPE(t, vsa(p, msMPPESendKey), []byte(secret), auth)
	if !bytes.Equal(append(recv, send...), msk) {
		t.Error("keys aren't the MSK")
	}

	if p, _, _ := ttlsLogin(t, s, "alice", "wrong"); p.code != codeAccessReject {
		t.Errorf("wrong password: %d", p.code)
	}
	// The inner user must be the outer identity.
	if p, _, _ := ttlsLogin(t, s, "bob", "right password"); p.code != codeAccessReject {
		t.Errorf("other user: %d", p.code)
	}
}

func TestPAP(t *testing.T) {
	b := append(avp(avpUserName, []byte("alice")), avp(avpUserPassword, []byte("pw\x00\x00"))...)
	if u, pw, ok, err := pap(b); !ok || err != nil || u != "alice" || pw != "pw" {
		t.Errorf("%q %q %v %v", u, pw, ok, err)
	}
	if _, _, ok, err := pap(b[:10]); ok || err != nil {
		t.Errorf("partial: %v %v", ok, err)
	}
	// Another inner method (MS-CHAP-Challenge, a vendor AVP, mandatory).
	if _, _, _, err := pap(avp(79, []byte("x"))); err == nil {
		t.Error("EAP inside taken")
	}
}
