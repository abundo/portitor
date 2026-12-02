// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package radius is the RADIUS server that IPsec's charon (its eap-radius
// plugin) asks to check a remote-access login: RFC 2865 packets with the
// RFC 2869 Message-Authenticator, carrying EAP (RFC 3579). The packet code
// is factum2's internal/radius, cut down. It answers EAP-GTC and EAP-TTLS
// with PAP inside (the password, and a TOTP code after it, checked by a
// function the agent gives it) and EAP-MSCHAPv2.
package radius

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/subtle"
	"encoding/binary"
	"errors"
)

const (
	codeAccessRequest   byte = 1
	codeAccessAccept    byte = 2
	codeAccessReject    byte = 3
	codeAccessChallenge byte = 11

	attrUserName             byte = 1
	attrReplyMessage         byte = 18
	attrState                byte = 24
	attrEAPMessage           byte = 79
	attrMessageAuthenticator byte = 80

	maxPacket = 4096
)

var (
	errShortPacket = errors.New("radius: short packet")
	errBadLength   = errors.New("radius: bad length")
	errBadAttr     = errors.New("radius: bad attribute")
	errNoMA        = errors.New("radius: missing message-authenticator")
	errBadMA       = errors.New("radius: bad message-authenticator")
)

// packet is a parsed RADIUS message. raw is the on-wire bytes of Length,
// which is what the Message-Authenticator covers.
type packet struct {
	code  byte
	id    byte
	auth  [16]byte
	raw   []byte
	attrs []attribute
}

type attribute struct {
	typ   byte
	value []byte
}

func parse(b []byte) (packet, error) {
	if len(b) < 20 {
		return packet{}, errShortPacket
	}
	length := int(binary.BigEndian.Uint16(b[2:4]))
	if length < 20 || length > len(b) || length > maxPacket {
		return packet{}, errBadLength
	}
	p := packet{code: b[0], id: b[1], raw: append([]byte(nil), b[:length]...)}
	copy(p.auth[:], b[4:20])
	attrs, err := attributes(p.raw[20:])
	if err != nil {
		return packet{}, err
	}
	p.attrs = attrs
	return p, nil
}

func attributes(b []byte) ([]attribute, error) {
	var out []attribute
	for len(b) > 0 {
		if len(b) < 2 {
			return nil, errBadAttr
		}
		n := int(b[1])
		if n < 2 || n > len(b) {
			return nil, errBadAttr
		}
		out = append(out, attribute{typ: b[0], value: append([]byte(nil), b[2:n]...)})
		b = b[n:]
	}
	return out, nil
}

func (p packet) value(typ byte) []byte {
	for _, a := range p.attrs {
		if a.typ == typ {
			return a.value
		}
	}
	return nil
}

func (p packet) count(typ byte) int {
	n := 0
	for _, a := range p.attrs {
		if a.typ == typ {
			n++
		}
	}
	return n
}

// eap is the EAP packet of the EAP-Message attributes, joined (RFC 3579).
func (p packet) eap() []byte {
	var out []byte
	for _, a := range p.attrs {
		if a.typ == attrEAPMessage {
			out = append(out, a.value...)
		}
	}
	return out
}

// verifyMessageAuthenticator checks the RFC 2869 Message-Authenticator of
// raw, which must have one: HMAC-MD5 over the packet with the attribute's
// value as 16 zero bytes.
func verifyMessageAuthenticator(p packet, secret []byte) error {
	if p.count(attrMessageAuthenticator) != 1 {
		return errNoMA
	}
	body := p.raw
	off := 20
	var got []byte
	for off < len(body) {
		n := int(body[off+1])
		if body[off] == attrMessageAuthenticator {
			if n != 18 {
				return errBadMA
			}
			got = body[off+2 : off+18]
			break
		}
		off += n
	}
	buf := append([]byte(nil), body...)
	for i := 0; i < 16; i++ {
		buf[off+2+i] = 0
	}
	mac := hmac.New(md5.New, secret)
	mac.Write(buf)
	if subtle.ConstantTimeCompare(mac.Sum(nil), got) != 1 {
		return errBadMA
	}
	return nil
}

// response builds an answer to req: its Message-Authenticator is calculated
// with the request authenticator in the header (RFC 2869), then the
// response authenticator replaces it (RFC 2865).
func response(req packet, code byte, secret []byte, extra []byte) []byte {
	attrs := appendAttr(nil, attrMessageAuthenticator, make([]byte, 16))
	attrs = append(attrs, extra...)
	pkt := make([]byte, 20+len(attrs))
	pkt[0] = code
	pkt[1] = req.id
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	copy(pkt[4:20], req.auth[:])
	copy(pkt[20:], attrs)
	mac := hmac.New(md5.New, secret)
	mac.Write(pkt)
	copy(pkt[22:38], mac.Sum(nil))
	sum := md5.New()
	sum.Write(pkt)
	sum.Write(secret)
	copy(pkt[4:20], sum.Sum(nil))
	return pkt
}

func appendAttr(dst []byte, typ byte, val []byte) []byte {
	dst = append(dst, typ, byte(len(val)+2))
	return append(dst, val...)
}

// appendEAP appends an EAP packet as EAP-Message attributes of at most 253
// bytes each.
func appendEAP(dst, eap []byte) []byte {
	for len(eap) > 0 {
		n := min(len(eap), 253)
		dst = appendAttr(dst, attrEAPMessage, eap[:n])
		eap = eap[n:]
	}
	return dst
}
