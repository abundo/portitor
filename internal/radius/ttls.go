// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package radius

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"sync"
	"time"
)

// EAP-TTLS (RFC 5281) with PAP inside: the password logins of the clients
// built into Windows, macOS and iOS. The TLS server is crypto/tls on a
// connection made of the EAP messages: each response's TLS records go in,
// what the server writes until it waits for more comes out, in fragments.
// TLS 1.2 only: RFC 5281's keys are made by its PRF, and TLS 1.3 for TTLS
// (RFC 9427) differs.

const (
	eapTTLS byte = 21

	ttlsLength byte = 0x80
	ttlsMore   byte = 0x40
	ttlsStart  byte = 0x20

	// ttlsFragment is the most TLS data in one EAP request: the request
	// goes to the client in an IKE message, which must not need IP
	// fragments.
	ttlsFragment = 1000
	// ttlsMaxMessage bounds a client's message, its fragments joined.
	ttlsMaxMessage = 64 << 10
	// ttlsStep bounds the TLS server's work on one message.
	ttlsStep = 10 * time.Second

	avpUserName     = 1
	avpUserPassword = 2
)

// ttlsResult is what the TLS server learnt: the inner user and password,
// and the keys (MSK) the tunnel is made of.
type ttlsResult struct {
	user, password string
	msk            []byte
	err            error
}

// ttls is one client's TLS server, running in its own goroutine.
type ttls struct {
	cancel context.CancelFunc
	in     chan []byte
	idle   chan struct{}
	done   chan ttlsResult

	mu  sync.Mutex
	out bytes.Buffer

	frag    []byte // the client's fragments, joined
	pending []byte // the server's output not yet sent
}

func startTTLS(cfg *tls.Config) (*ttls, error) {
	ctx, cancel := context.WithCancel(context.Background())
	t := &ttls{cancel: cancel, in: make(chan []byte), idle: make(chan struct{}), done: make(chan ttlsResult, 1)}
	go t.run(ctx, cfg)
	// It waits for the ClientHello.
	if _, err := t.wait(); err != nil {
		cancel()
		return nil, err
	}
	return t, nil
}

func (t *ttls) close() { t.cancel() }

func (t *ttls) run(ctx context.Context, cfg *tls.Config) {
	tc := tls.Server(&ttlsConn{t: t, ctx: ctx}, cfg)
	t.done <- func() ttlsResult {
		if err := tc.HandshakeContext(ctx); err != nil {
			return ttlsResult{err: err}
		}
		var buf []byte
		b := make([]byte, 4096)
		for {
			n, err := tc.Read(b)
			if err != nil {
				return ttlsResult{err: err}
			}
			buf = append(buf, b[:n]...)
			user, password, complete, err := pap(buf)
			if err != nil {
				return ttlsResult{err: err}
			}
			if complete {
				st := tc.ConnectionState()
				msk, err := st.ExportKeyingMaterial("ttls keying material", nil, 64)
				return ttlsResult{user: user, password: password, msk: msk, err: err}
			}
			if len(buf) > 4096 {
				return ttlsResult{err: errors.New("ttls: no password")}
			}
		}
	}()
}

// wait waits until the TLS server waits for more from the client (false)
// or is done (true), and returns what it wrote meanwhile.
func (t *ttls) wait() (bool, error) {
	select {
	case <-t.idle:
		return false, nil
	case r := <-t.done:
		t.done <- r
		return true, nil
	case <-time.After(ttlsStep):
		return false, errors.New("ttls: timeout")
	}
}

func (t *ttls) output() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	b := append([]byte(nil), t.out.Bytes()...)
	t.out.Reset()
	return b
}

// ttlsConn is the TLS server's side of the EAP messages.
type ttlsConn struct {
	t   *ttls
	ctx context.Context
	buf []byte
}

func (c *ttlsConn) Read(p []byte) (int, error) {
	if len(c.buf) == 0 {
		select {
		case c.t.idle <- struct{}{}:
		case <-c.ctx.Done():
			return 0, net.ErrClosed
		}
		select {
		case b := <-c.t.in:
			c.buf = b
		case <-c.ctx.Done():
			return 0, net.ErrClosed
		}
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

func (c *ttlsConn) Write(p []byte) (int, error) {
	c.t.mu.Lock()
	defer c.t.mu.Unlock()
	if c.t.out.Len()+len(p) > ttlsMaxMessage {
		return 0, errors.New("ttls: too much output")
	}
	return c.t.out.Write(p)
}

func (c *ttlsConn) Close() error                     { c.t.cancel(); return nil }
func (c *ttlsConn) LocalAddr() net.Addr              { return ttlsAddr{} }
func (c *ttlsConn) RemoteAddr() net.Addr             { return ttlsAddr{} }
func (c *ttlsConn) SetDeadline(time.Time) error      { return nil }
func (c *ttlsConn) SetReadDeadline(time.Time) error  { return nil }
func (c *ttlsConn) SetWriteDeadline(time.Time) error { return nil }

type ttlsAddr struct{}

func (ttlsAddr) Network() string { return "eap" }
func (ttlsAddr) String() string  { return "eap-ttls" }

// pap reads the inner AVPs (RFC 5281 section 10): User-Name and
// User-Password, the password padded with zero bytes. complete is false
// while either is missing and more may follow.
func pap(b []byte) (user, password string, complete bool, err error) {
	var gotUser, gotPassword bool
	for len(b) > 0 {
		if len(b) < 8 {
			return "", "", false, nil
		}
		code := binary.BigEndian.Uint32(b[0:4])
		flags := b[4]
		length := int(b[5])<<16 | int(b[6])<<8 | int(b[7])
		if length < 8 {
			return "", "", false, errors.New("ttls: bad AVP")
		}
		if len(b) < length {
			return "", "", false, nil
		}
		data := b[8:length]
		vendor := flags&0x80 != 0
		if vendor {
			if len(data) < 4 {
				return "", "", false, errors.New("ttls: bad AVP")
			}
			data = data[4:]
		}
		switch {
		case !vendor && code == avpUserName:
			user, gotUser = string(data), true
		case !vendor && code == avpUserPassword:
			password, gotPassword = string(bytes.TrimRight(data, "\x00")), true
		case flags&0x40 != 0:
			// A mandatory AVP this server doesn't know: another
			// inner method.
			return "", "", false, errors.New("ttls: only PAP is taken")
		}
		pad := (length + 3) &^ 3
		if pad > len(b) {
			pad = len(b)
		}
		b = b[pad:]
	}
	if gotUser && gotPassword {
		if user == "" || len(user) > 253 || password == "" || len(password) > 256 {
			return "", "", false, errors.New("ttls: bad user or password")
		}
		return user, password, true, nil
	}
	return "", "", false, nil
}

// ttlsRequest is an EAP-TTLS request: flags, the total length on the first
// of several fragments, and the data.
func ttlsRequest(id, flags byte, total int, data []byte) []byte {
	b := []byte{flags}
	if flags&ttlsLength != 0 {
		b = binary.BigEndian.AppendUint32(b, uint32(total))
	}
	return eapPacket(eapRequest, id, eapTTLS, append(b, data...))
}

// next is the request with the next fragment of the pending output.
func (t *ttls) next(id byte, first bool) []byte {
	n := min(len(t.pending), ttlsFragment)
	var flags byte
	if n < len(t.pending) {
		flags |= ttlsMore
		if first {
			flags |= ttlsLength
		}
	}
	total := len(t.pending)
	frag := t.pending[:n]
	t.pending = t.pending[n:]
	return ttlsRequest(id, flags, total, frag)
}

// ttlsStep handles an EAP-TTLS response: an acknowledgment of a fragment
// (the next one), a fragment of the client's message (an acknowledgment),
// or a whole message, given to the TLS server: its answer, or, once it is
// done, the login checked.
func (s *Server) ttlsStep(ctx context.Context, req packet, id byte, data []byte, sess *session) []byte {
	t := sess.ttls
	if len(data) < 1 {
		return s.ttlsReject(req, id, sess)
	}
	flags := data[0]
	data = data[1:]
	if flags&ttlsLength != 0 {
		if len(data) < 4 {
			return s.ttlsReject(req, id, sess)
		}
		data = data[4:]
	}
	next := &session{user: sess.user, eapID: id + 1, method: eapTTLS, ttls: t}
	if len(data) == 0 && flags&ttlsMore == 0 && len(t.pending) > 0 {
		return s.challenge(req, next, t.next(next.eapID, false))
	}
	if len(t.frag)+len(data) > ttlsMaxMessage {
		return s.ttlsReject(req, id, sess)
	}
	t.frag = append(t.frag, data...)
	if flags&ttlsMore != 0 {
		return s.challenge(req, next, ttlsRequest(next.eapID, 0, 0, nil))
	}
	msg := t.frag
	t.frag = nil
	select {
	case t.in <- msg:
	case r := <-t.done:
		t.done <- r
	case <-time.After(ttlsStep):
		return s.ttlsReject(req, id, sess)
	}
	done, err := t.wait()
	if err != nil {
		return s.ttlsReject(req, id, sess)
	}
	t.pending = t.output()
	if !done {
		if len(t.pending) == 0 {
			return s.ttlsReject(req, id, sess)
		}
		return s.challenge(req, next, t.next(next.eapID, true))
	}
	r := <-t.done
	t.close()
	// The inner user is the one logged in; the outer identity must be
	// the same, as it is the IKE session's user that a commit's check of
	// who may log in sees.
	switch {
	case r.err != nil || len(r.msk) != 64:
		slog.Warn("radius: eap-ttls", "user", sess.user, "err", r.err)
		return s.reject(req, id)
	case r.user != sess.user:
		slog.Warn("radius: eap-ttls: the outer identity isn't the user", "outer", sess.user, "user", r.user)
		return s.reject(req, id)
	}
	if err := s.methods.Check(ctx, r.user, r.password); err != nil {
		return s.reject(req, id)
	}
	// MS-MPPE-Recv-Key the MSK's first half, Send-Key the second (RFC
	// 5281 section 8, as EAP-TLS).
	sess.recv, sess.send = r.msk[:32], r.msk[32:]
	return s.accept(req, id, sess)
}

func (s *Server) ttlsReject(req packet, id byte, sess *session) []byte {
	if sess.ttls != nil {
		sess.ttls.close()
	}
	return s.reject(req, id)
}

// ttlsConfig is the TLS server's configuration: the certificate the
// agent gives, TLS 1.2.
func (s *Server) ttlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return s.methods.Certificate()
		},
	}
}
