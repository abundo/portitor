// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package radius

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"sync"
	"time"
)

// EAP codes and types (RFC 3748).
const (
	eapRequest  byte = 1
	eapResponse byte = 2
	eapSuccess  byte = 3
	eapFailure  byte = 4

	eapIdentity byte = 1
	eapNak      byte = 3
	eapGTC      byte = 6
)

// Check checks a login: the EAP identity and what the client sent as its
// password (with a TOTP code after it, when the user has two-factor login).
// It returns nil to let the user in. It may take its time (a refused login
// waits): retransmits of the request are answered from a cache meanwhile,
// never checked again.
type Check func(ctx context.Context, user, password string) error

// MSCHAPv2 checks an MS-CHAPv2 login (at a domain controller): the user's
// account name, ChallengeHash's 8 bytes and the NT-Response. It returns MD4
// of the password's NT hash, which the success message and the keys are
// made of. Like Check, it may take its time.
type MSCHAPv2 func(ctx context.Context, user string, challenge, ntResponse []byte) ([]byte, error)

// Methods are a server's ways to check a login: GTC (the password, with
// Check) always; MS-CHAPv2 when MSCHAPv2 is set, offered first to the users
// UseMSCHAPv2 names (the directory's); EAP-TTLS with PAP inside (the
// password, with Check) when Certificate is set, the TLS server's. A
// client's Nak picks another.
type Methods struct {
	Check       Check
	MSCHAPv2    MSCHAPv2
	UseMSCHAPv2 func(user string) bool
	Certificate func() (*tls.Certificate, error)
}

// Server answers Access-Requests with EAP-GTC, EAP-MSCHAPv2 and EAP-TTLS.
type Server struct {
	secret  []byte
	methods Methods
	now     func() time.Time

	mu       sync.Mutex
	sessions map[string]*session // by State
	answers  map[answerKey]*answer
}

// session is an exchange between a request and its response: the method,
// and for MS-CHAPv2 its challenge and, once checked, the keys.
type session struct {
	user    string
	eapID   byte
	method  byte
	expires time.Time
	// MS-CHAPv2: the authenticator challenge; after the response, the keys
	// sent with the Access-Accept.
	challenge  []byte
	send, recv []byte
	// EAP-TTLS: the client's TLS server.
	ttls *ttls
}

// answerKey is a request: retransmits have the same id and authenticator.
type answerKey struct {
	id   byte
	auth [16]byte
}

// answer is a request's response, nil while it is being worked out.
type answer struct {
	pkt     []byte
	expires time.Time
}

const (
	sessionTTL  = 60 * time.Second
	answerTTL   = 30 * time.Second
	maxSessions = 4096
)

// NewServer is a server with the shared secret charon has.
func NewServer(secret string, m Methods) *Server {
	return &Server{secret: []byte(secret), methods: m, now: time.Now,
		sessions: map[string]*session{}, answers: map[answerKey]*answer{}}
}

// Handle answers one packet; nil drops it (not an Access-Request with a
// good Message-Authenticator, or a retransmit still being worked out).
func (s *Server) Handle(ctx context.Context, raw []byte) []byte {
	req, err := parse(raw)
	if err != nil || req.code != codeAccessRequest || verifyMessageAuthenticator(req, s.secret) != nil {
		return nil
	}
	key := answerKey{req.id, req.auth}
	s.mu.Lock()
	s.expire()
	if a, ok := s.answers[key]; ok {
		s.mu.Unlock()
		return a.pkt // nil: still being worked out
	}
	s.answers[key] = &answer{expires: s.now().Add(answerTTL)}
	s.mu.Unlock()

	out := s.answer(ctx, req)
	s.mu.Lock()
	if a, ok := s.answers[key]; ok {
		a.pkt = out
	}
	s.mu.Unlock()
	return out
}

func (s *Server) answer(ctx context.Context, req packet) []byte {
	eap := req.eap()
	if len(eap) < 5 || eap[0] != eapResponse || int(binary.BigEndian.Uint16(eap[2:4])) != len(eap) {
		return s.reject(req, 0)
	}
	id, typ, data := eap[1], eap[4], eap[5:]
	if typ == eapIdentity {
		user := string(data)
		if user == "" || len(user) > 253 {
			return s.reject(req, id)
		}
		method := eapGTC
		if s.methods.MSCHAPv2 != nil && s.methods.UseMSCHAPv2 != nil && s.methods.UseMSCHAPv2(user) {
			method = eapMSCHAPv2
		}
		return s.request(req, &session{user: user, eapID: id + 1, method: method})
	}
	state := string(req.value(attrState))
	s.mu.Lock()
	sess := s.sessions[state]
	delete(s.sessions, state)
	s.mu.Unlock()
	if sess == nil {
		return s.reject(req, id)
	}
	if sess.eapID != id || (typ != sess.method && typ != eapNak) {
		return s.ttlsReject(req, id, sess)
	}
	switch {
	case typ == eapNak:
		// The client wants another method: the other one, if it is in
		// its list and here.
		if sess.ttls != nil {
			sess.ttls.close()
		}
		for _, want := range data {
			if want != sess.method && s.offers(want) {
				return s.request(req, &session{user: sess.user, eapID: id + 1, method: want})
			}
		}
		return s.reject(req, id)
	case typ == eapTTLS:
		return s.ttlsStep(ctx, req, id, data, sess)
	case typ == eapGTC:
		if len(data) == 0 || len(data) > 1024 {
			return s.reject(req, id)
		}
		if err := s.methods.Check(ctx, sess.user, string(data)); err != nil {
			return s.reject(req, id)
		}
		return s.accept(req, id, sess)
	default:
		return s.mschapv2(ctx, req, id, data, sess)
	}
}

// offers says whether the server takes a method.
func (s *Server) offers(m byte) bool {
	switch m {
	case eapGTC:
		return true
	case eapMSCHAPv2:
		return s.methods.MSCHAPv2 != nil
	case eapTTLS:
		return s.methods.Certificate != nil
	}
	return false
}

// request sends a session's method's request: the GTC prompt, or an
// MS-CHAPv2 challenge, and keeps the session for its response.
func (s *Server) request(req packet, sess *session) []byte {
	var e []byte
	switch sess.method {
	case eapTTLS:
		t, err := startTTLS(s.ttlsConfig())
		if err != nil {
			return s.reject(req, sess.eapID)
		}
		sess.ttls = t
		e = ttlsRequest(sess.eapID, ttlsStart, 0, nil)
	case eapMSCHAPv2:
		sess.challenge = make([]byte, 16)
		if _, err := rand.Read(sess.challenge); err != nil {
			return s.reject(req, sess.eapID)
		}
		e = msPacket(sess.eapID, msChallenge, sess.eapID, append([]byte{16}, append(sess.challenge, "portitor"...)...))
	default:
		e = eapPacket(eapRequest, sess.eapID, eapGTC, []byte("Password: "))
	}
	return s.challenge(req, sess, e)
}

// challenge is an Access-Challenge carrying e, with a new State for sess.
func (s *Server) challenge(req packet, sess *session, e []byte) []byte {
	state := make([]byte, 16)
	if _, err := rand.Read(state); err != nil {
		return s.reject(req, sess.eapID)
	}
	sess.expires = s.now().Add(sessionTTL)
	s.mu.Lock()
	if len(s.sessions) >= maxSessions {
		s.mu.Unlock()
		return s.ttlsReject(req, sess.eapID, sess)
	}
	s.sessions[string(state)] = sess
	s.mu.Unlock()
	return response(req, codeAccessChallenge, s.secret, appendAttr(appendEAP(nil, e), attrState, state))
}

// mschapv2 handles an EAP-MSCHAPv2 response: the client's response to the
// challenge, checked, then the success message; or the client's
// acknowledgment of it, the Access-Accept with the keys.
func (s *Server) mschapv2(ctx context.Context, req packet, id byte, data []byte, sess *session) []byte {
	if len(data) < 1 {
		return s.reject(req, id)
	}
	switch op := data[0]; {
	case op == msSuccess && sess.send != nil:
		return s.accept(req, id, sess)
	case op == msResponse && sess.send == nil:
		// OpCode, MS-CHAPv2-ID, MS-Length, Value-Size (49), the response
		// (peer challenge 16, reserved 8, NT-Response 24, flags), name.
		if len(data) < 4+1+49 || data[4] != 49 {
			return s.reject(req, id)
		}
		resp := data[5 : 5+49]
		peer, nt := resp[:16], resp[24:48]
		user := samAccount(sess.user)
		hh, err := s.methods.MSCHAPv2(ctx, user, challengeHash(peer, sess.challenge, user), nt)
		if err != nil || len(hh) != 16 {
			return s.reject(req, id)
		}
		auth := authenticatorResponse(hh, nt, peer, sess.challenge, user)
		sess.send, sess.recv = mppeKeys(hh, nt)
		msg := "S=" + strings.ToUpper(hex.EncodeToString(auth)) + " M=OK"
		next := &session{user: sess.user, eapID: id + 1, method: eapMSCHAPv2, send: sess.send, recv: sess.recv}
		return s.challenge(req, next, msPacket(next.eapID, msSuccess, data[1], []byte(msg)))
	default:
		return s.reject(req, id)
	}
}

// accept is the Access-Accept: EAP-Success, and MS-CHAPv2's keys.
func (s *Server) accept(req packet, id byte, sess *session) []byte {
	extra := appendAttr(appendEAP(nil, eapPacket(eapSuccess, id, 0, nil)), attrUserName, []byte(sess.user))
	if sess.send != nil {
		salt := make([]byte, 4)
		if _, err := rand.Read(salt); err != nil {
			return s.reject(req, id)
		}
		salt[0] |= 0x80
		salt[2] |= 0x80
		extra = append(extra, mppeAttr(msMPPERecvKey, sess.recv, s.secret, req.auth[:], salt[:2])...)
		extra = append(extra, mppeAttr(msMPPESendKey, sess.send, s.secret, req.auth[:], salt[2:])...)
	}
	return response(req, codeAccessAccept, s.secret, extra)
}

func (s *Server) reject(req packet, id byte) []byte {
	return response(req, codeAccessReject, s.secret, appendEAP(nil, eapPacket(eapFailure, id, 0, nil)))
}

// eapPacket is an EAP packet; Success and Failure have no type.
func eapPacket(code, id, typ byte, data []byte) []byte {
	b := []byte{code, id, 0, 0}
	if code == eapRequest || code == eapResponse {
		b = append(b, typ)
		b = append(b, data...)
	}
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	return b
}

// expire forgets old sessions and answers; s.mu is held.
func (s *Server) expire() {
	now := s.now()
	for k, v := range s.sessions {
		if now.After(v.expires) {
			if v.ttls != nil {
				v.ttls.close()
			}
			delete(s.sessions, k)
		}
	}
	for k, v := range s.answers {
		if now.After(v.expires) {
			delete(s.answers, k)
		}
	}
}
