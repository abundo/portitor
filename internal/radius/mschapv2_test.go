// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package radius

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/md4"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func md4Of(b []byte) []byte {
	h := md4.New()
	h.Write(b)
	return h.Sum(nil)
}

// RFC 2759 9.2 and RFC 3079 3.5.3.
func TestMSCHAPv2Vectors(t *testing.T) {
	auth := unhex(t, "5B5D7C7D7B3F2F3E3C2C602132262628")
	peer := unhex(t, "21402324255E262A28295F2B3A337C7E")
	nt := unhex(t, "82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF")
	if got := ntResponse("clientPass", peer, auth, "User"); !bytes.Equal(got, nt) {
		t.Errorf("NT-Response %X", got)
	}
	hh := md4Of(ntHash("clientPass"))
	if got := strings.ToUpper(hex.EncodeToString(authenticatorResponse(hh, nt, peer, auth, "User"))); got != "407A5589115FD0D6209F510FE9C04566932CDA56" {
		t.Errorf("authenticator response %s", got)
	}
	// RFC 3079's example is the server's send key (IsSend, IsServer).
	send, _ := mppeKeys(hh, nt)
	if got := strings.ToUpper(hex.EncodeToString(send)); got != "8B7CDC149B993A1BA118CB153F56DCCB" {
		t.Errorf("send key %s", got)
	}
}

// decryptMPPE undoes mppeAttr (RFC 2548 2.4.2).
func decryptMPPE(t *testing.T, val, secret, reqAuth []byte) []byte {
	t.Helper()
	salt, c := val[:2], val[2:]
	prev := append(append([]byte(nil), reqAuth...), salt...)
	var plain []byte
	for i := 0; i < len(c); i += 16 {
		b := md5.Sum(append(append([]byte(nil), secret...), prev...))
		for j := 0; j < 16; j++ {
			plain = append(plain, c[i+j]^b[j])
		}
		prev = c[i : i+16]
	}
	return plain[1 : 1+int(plain[0])]
}

// vsa is the Microsoft vendor attribute typ of a packet.
func vsa(p packet, typ byte) []byte {
	for _, a := range p.attrs {
		if a.typ == 26 && len(a.value) > 6 && binary.BigEndian.Uint32(a.value) == vendorMicrosoft && a.value[4] == typ {
			return a.value[6:]
		}
	}
	return nil
}

func TestEAPMSCHAPv2(t *testing.T) {
	const password = "clientPass"
	var checked string
	s := NewServer(secret, Methods{
		Check: func(context.Context, string, string) error { return errors.New("not GTC") },
		MSCHAPv2: func(_ context.Context, user string, challenge, nt []byte) ([]byte, error) {
			checked = user
			// A domain controller: the session key of the password.
			return md4Of(ntHash(password)), nil
		},
		UseMSCHAPv2: func(user string) bool { return user != "local" },
	})
	req := request(1, 1, eapPacket(eapResponse, 7, eapIdentity, []byte(`EXAMPLE\alice`)), nil)
	ch := checkResponse(t, req, s.Handle(t.Context(), req))
	e := ch.eap()
	if ch.code != codeAccessChallenge || e[4] != eapMSCHAPv2 || e[5] != msChallenge || e[9] != 16 {
		t.Fatalf("challenge %v", e)
	}
	authChal := e[10:26]

	// The client's response, as RFC 2759 makes it.
	peer := bytes.Repeat([]byte{7}, 16)
	nt := ntResponse(password, peer, authChal, "alice")
	resp := append([]byte{msResponse, e[6], 0, 0, 49}, peer...)
	resp = append(resp, make([]byte, 8)...)
	resp = append(resp, nt...)
	resp = append(resp, 0)
	resp = append(resp, `EXAMPLE\alice`...)
	binary.BigEndian.PutUint16(resp[2:4], uint16(len(resp)))
	req = request(2, 2, eapPacket(eapResponse, e[1], eapMSCHAPv2, resp), ch.value(attrState))
	ok := checkResponse(t, req, s.Handle(t.Context(), req))
	e = ok.eap()
	hh := md4Of(ntHash(password))
	wantS := "S=" + strings.ToUpper(hex.EncodeToString(authenticatorResponse(hh, nt, peer, authChal, "alice")))
	if ok.code != codeAccessChallenge || e[5] != msSuccess || !strings.HasPrefix(string(e[9:]), wantS) || checked != "alice" {
		t.Fatalf("success request %q (checked %q)", e[9:], checked)
	}

	// The client's acknowledgment: the Access-Accept with the keys.
	req = request(3, 3, eapPacket(eapResponse, e[1], eapMSCHAPv2, []byte{msSuccess}), ok.value(attrState))
	acc := checkResponse(t, req, s.Handle(t.Context(), req))
	if acc.code != codeAccessAccept || acc.eap()[0] != eapSuccess {
		t.Fatalf("accept %d", acc.code)
	}
	send, recv := mppeKeys(hh, nt)
	auth := req[4:20]
	if got := decryptMPPE(t, vsa(acc, msMPPERecvKey), []byte(secret), auth); !bytes.Equal(got, recv) {
		t.Errorf("recv key %X", got)
	}
	if got := decryptMPPE(t, vsa(acc, msMPPESendKey), []byte(secret), auth); !bytes.Equal(got, send) {
		t.Errorf("send key %X", got)
	}

	// A local user is offered GTC; a client that wants MS-CHAPv2 Naks.
	req = request(4, 4, eapPacket(eapResponse, 1, eapIdentity, []byte("local")), nil)
	ch = checkResponse(t, req, s.Handle(t.Context(), req))
	if e = ch.eap(); e[4] != eapGTC {
		t.Fatalf("local user offered %d", e[4])
	}
	req = request(5, 5, eapPacket(eapResponse, e[1], eapNak, []byte{eapMSCHAPv2}), ch.value(attrState))
	ch = checkResponse(t, req, s.Handle(t.Context(), req))
	if e = ch.eap(); ch.code != codeAccessChallenge || e[4] != eapMSCHAPv2 {
		t.Errorf("nak to MS-CHAPv2: %d %v", ch.code, e)
	}
}
