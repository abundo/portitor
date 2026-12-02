// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package radius

import (
	"crypto/des"
	"crypto/md5"
	"crypto/sha1"
	"encoding/binary"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
)

// MS-CHAPv2 (RFC 2759) in EAP (draft-kamath-pppext-eap-mschapv2), its keys
// for IKEv2 (RFC 3079), and their transport in the Access-Accept (RFC 2548).
// The crypto is factum2's internal/radius/mschap.go.

// EAP-MSCHAPv2 op codes.
const (
	msChallenge byte = 1
	msResponse  byte = 2
	msSuccess   byte = 3
	msFailure   byte = 4

	eapMSCHAPv2 byte = 26

	vendorMicrosoft = 311
	msMPPESendKey   = 16
	msMPPERecvKey   = 17
)

var (
	magic1    = []byte("Magic server to client signing constant")
	magic2    = []byte("Pad to make it do more than one iteration")
	mppeMagic = []byte("This is the MPPE Master Key")
	// RFC 3079's Magic2 and Magic3: the client's send key is the server's
	// receive key.
	mppeClientSend = []byte("On the client side, this is the send key; on the server side, it is the receive key.")
	mppeClientRecv = []byte("On the client side, this is the receive key; on the server side, it is the send key.")
)

// challengeHash is the 8-octet challenge a domain controller verifies.
// username is the bare login name, without a domain.
func challengeHash(peer, authenticator []byte, username string) []byte {
	h := sha1.New()
	h.Write(peer)
	h.Write(authenticator)
	h.Write([]byte(username))
	return h.Sum(nil)[:8]
}

// authenticatorResponse is the 20 octets of the success message's S=.
// passwordHashHash is MD4 of the NT hash, which a domain controller returns
// as the user session key once it accepts the response.
func authenticatorResponse(passwordHashHash, ntResponse, peer, authenticator []byte, username string) []byte {
	d := sha1.New()
	d.Write(passwordHashHash)
	d.Write(ntResponse)
	d.Write(magic1)
	digest := d.Sum(nil)
	h := sha1.New()
	h.Write(digest)
	h.Write(challengeHash(peer, authenticator, username))
	h.Write(magic2)
	return h.Sum(nil)
}

// mppeKeys are the server's 128-bit MPPE keys (RFC 3079 3.4 and 3.5).
func mppeKeys(passwordHashHash, ntResponse []byte) (send, recv []byte) {
	m := sha1.New()
	m.Write(passwordHashHash)
	m.Write(ntResponse)
	m.Write(mppeMagic)
	master := m.Sum(nil)[:16]
	start := func(magic []byte) []byte {
		h := sha1.New()
		h.Write(master)
		h.Write(make([]byte, 40))
		h.Write(magic)
		pad := make([]byte, 40)
		for i := range pad {
			pad[i] = 0xf2
		}
		h.Write(pad)
		return h.Sum(nil)[:16]
	}
	return start(mppeClientRecv), start(mppeClientSend)
}

// mppeAttr is an MS-MPPE-Send-Key or -Recv-Key vendor attribute, its key
// encrypted with the secret and the request's authenticator (RFC 2548
// 2.4.2): a salt, then the key's length, the key and zeros to 16-byte
// blocks.
func mppeAttr(typ byte, key, secret, reqAuth, salt []byte) []byte {
	plain := append([]byte{byte(len(key))}, key...)
	for len(plain)%16 != 0 {
		plain = append(plain, 0)
	}
	out := append([]byte(nil), salt...)
	prev := append(append([]byte(nil), reqAuth...), salt...)
	for i := 0; i < len(plain); i += 16 {
		h := md5.New()
		h.Write(secret)
		h.Write(prev)
		b := h.Sum(nil)
		c := make([]byte, 16)
		for j := range c {
			c[j] = plain[i+j] ^ b[j]
		}
		out = append(out, c...)
		prev = c
	}
	return vendorAttr(vendorMicrosoft, typ, out)
}

// vendorAttr is a Vendor-Specific attribute (26) with one sub-attribute.
func vendorAttr(vendor uint32, typ byte, val []byte) []byte {
	v := binary.BigEndian.AppendUint32(nil, vendor)
	v = append(v, typ, byte(len(val)+2))
	v = append(v, val...)
	return appendAttr(nil, 26, v)
}

// samAccount strips DOMAIN\user and user@domain down to the account name
// Active Directory and ChallengeHash both use.
func samAccount(username string) string {
	username = strings.TrimSpace(username)
	if i := strings.LastIndex(username, "\\"); i >= 0 {
		username = username[i+1:]
	}
	if i := strings.IndexByte(username, '@'); i >= 0 {
		username = username[:i]
	}
	return username
}

// msPacket is an EAP-MSCHAPv2 request: its op code, id and data.
func msPacket(eapID, op, msID byte, data []byte) []byte {
	ms := []byte{op, msID, 0, 0}
	ms = append(ms, data...)
	binary.BigEndian.PutUint16(ms[2:4], uint16(len(ms)))
	return eapPacket(eapRequest, eapID, eapMSCHAPv2, ms)
}

// For tests: what a client sends for a known password.

func ntHash(password string) []byte {
	u := utf16.Encode([]rune(password))
	b := make([]byte, len(u)*2)
	for i, r := range u {
		b[i*2] = byte(r)
		b[i*2+1] = byte(r >> 8)
	}
	h := md4.New()
	h.Write(b)
	return h.Sum(nil)
}

func ntResponse(password string, peer, authenticator []byte, username string) []byte {
	z := make([]byte, 21)
	copy(z, ntHash(password))
	chal := challengeHash(peer, authenticator, username)
	out := make([]byte, 24)
	for i := 0; i < 3; i++ {
		blk, err := des.NewCipher(expandDESKey(z[i*7 : i*7+7]))
		if err != nil {
			return nil
		}
		blk.Encrypt(out[i*8:i*8+8], chal)
	}
	return out
}

func expandDESKey(b7 []byte) []byte {
	key := make([]byte, 8)
	key[0] = b7[0] >> 1
	key[1] = ((b7[0] & 0x01) << 6) | (b7[1] >> 2)
	key[2] = ((b7[1] & 0x03) << 5) | (b7[2] >> 3)
	key[3] = ((b7[2] & 0x07) << 4) | (b7[3] >> 4)
	key[4] = ((b7[3] & 0x0f) << 3) | (b7[4] >> 5)
	key[5] = ((b7[4] & 0x1f) << 2) | (b7[5] >> 6)
	key[6] = ((b7[5] & 0x3f) << 1) | (b7[6] >> 7)
	key[7] = b7[6] & 0x7f
	for i := range key {
		key[i] <<= 1
	}
	return key
}
