// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package radius

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"
)

const secret = "test-secret"

// request is an Access-Request as charon's eap-radius sends it.
func request(id byte, auth byte, eap []byte, state []byte) []byte {
	attrs := appendAttr(nil, attrUserName, []byte("alice"))
	attrs = appendEAP(attrs, eap)
	if state != nil {
		attrs = appendAttr(attrs, attrState, state)
	}
	attrs = appendAttr(attrs, attrMessageAuthenticator, make([]byte, 16))
	pkt := make([]byte, 20+len(attrs))
	pkt[0], pkt[1] = codeAccessRequest, id
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	for i := 4; i < 20; i++ {
		pkt[i] = auth
	}
	copy(pkt[20:], attrs)
	mac := hmac.New(md5.New, []byte(secret))
	mac.Write(pkt)
	copy(pkt[len(pkt)-16:], mac.Sum(nil))
	return pkt
}

// checkResponse checks a response's authenticator and returns it parsed.
func checkResponse(t *testing.T, req, resp []byte) packet {
	t.Helper()
	p, err := parse(resp)
	if err != nil {
		t.Fatal(err)
	}
	buf := append([]byte(nil), resp...)
	copy(buf[4:20], req[4:20])
	sum := md5.Sum(append(buf, secret...))
	if !bytes.Equal(sum[:], resp[4:20]) {
		t.Fatal("bad response authenticator")
	}
	copy(buf[4:20], req[4:20])
	if err := verifyMessageAuthenticator(packet{raw: buf[:len(resp)], attrs: p.attrs}, []byte(secret)); err != nil {
		t.Fatalf("message-authenticator: %v", err)
	}
	return p
}

func login(t *testing.T, s *Server, password string, auth byte) packet {
	t.Helper()
	req := request(1, auth, eapPacket(eapResponse, 7, eapIdentity, []byte("alice")), nil)
	ch := checkResponse(t, req, s.Handle(t.Context(), req))
	e := ch.eap()
	if ch.code != codeAccessChallenge || e[0] != eapRequest || e[1] != 8 || e[4] != eapGTC || ch.value(attrState) == nil {
		t.Fatalf("challenge %d %v", ch.code, e)
	}
	req = request(2, auth+1, eapPacket(eapResponse, 8, eapGTC, []byte(password)), ch.value(attrState))
	return checkResponse(t, req, s.Handle(t.Context(), req))
}

func TestGTC(t *testing.T) {
	s := NewServer(secret, Methods{Check: func(_ context.Context, user, password string) error {
		if user == "alice" && password == "right password" {
			return nil
		}
		return errors.New("no")
	}})
	if p := login(t, s, "right password", 10); p.code != codeAccessAccept || p.eap()[0] != eapSuccess {
		t.Errorf("accept: %d %v", p.code, p.eap())
	}
	if p := login(t, s, "wrong", 20); p.code != codeAccessReject || p.eap()[0] != eapFailure {
		t.Errorf("reject: %d %v", p.code, p.eap())
	}

	// A GTC response without its session, or after it was used.
	req := request(3, 30, eapPacket(eapResponse, 8, eapGTC, []byte("right password")), []byte("nope"))
	if p := checkResponse(t, req, s.Handle(t.Context(), req)); p.code != codeAccessReject {
		t.Errorf("no session: %d", p.code)
	}
	// A client that wants another method.
	req = request(4, 40, eapPacket(eapResponse, 8, eapNak, []byte{26}), nil)
	if p := checkResponse(t, req, s.Handle(t.Context(), req)); p.code != codeAccessReject {
		t.Errorf("nak: %d", p.code)
	}
	// A bad Message-Authenticator, or none: dropped.
	bad := request(5, 50, eapPacket(eapResponse, 1, eapIdentity, []byte("alice")), nil)
	bad[len(bad)-1] ^= 1
	if s.Handle(t.Context(), bad) != nil {
		t.Error("bad message-authenticator answered")
	}
}

// A retransmit while the login is being checked is not checked again, and
// gets the same answer afterwards.
func TestRetransmit(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	checks := 0
	s := NewServer(secret, Methods{Check: func(context.Context, string, string) error {
		mu.Lock()
		checks++
		mu.Unlock()
		<-release
		return nil
	}})
	req := request(1, 1, eapPacket(eapResponse, 7, eapIdentity, []byte("alice")), nil)
	ch, _ := parse(s.Handle(t.Context(), req))
	gtc := request(2, 2, eapPacket(eapResponse, 8, eapGTC, []byte("pw")), ch.value(attrState))
	done := make(chan []byte)
	go func() { done <- s.Handle(context.Background(), gtc) }()
	time.Sleep(50 * time.Millisecond)
	if s.Handle(t.Context(), gtc) != nil {
		t.Error("retransmit answered while checking")
	}
	close(release)
	first := <-done
	if again := s.Handle(t.Context(), gtc); !bytes.Equal(first, again) {
		t.Error("retransmit got another answer")
	}
	if checks != 1 {
		t.Errorf("%d checks", checks)
	}
}
