// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// A client of charon's VICI protocol (strongSwan's src/libcharon/plugins/
// vici/README.md): over a stream socket, packets of a 32-bit length and a
// type; a command's request and response, and the events a command
// streams, each with a message of sections, key/value pairs and lists.

// VICI packet types.
const (
	viciCmdRequest    = 0
	viciCmdResponse   = 1
	viciCmdUnknown    = 2
	viciEventRegister = 3
	viciEventUnreg    = 4
	viciEventConfirm  = 5
	viciEventUnknown  = 6
	viciEvent         = 7
	viciMaxPacket     = 512 * 1024
)

// VICI message elements.
const (
	viciSectionStart = 1
	viciSectionEnd   = 2
	viciKeyValue     = 3
	viciListStart    = 4
	viciListItem     = 5
	viciListEnd      = 6
)

// viciMsg is a VICI message: values are strings, []string (lists) and
// viciMsg (sections). Order is kept in keys.
type viciMsg struct {
	keys   []string
	values map[string]any
}

func newViciMsg() *viciMsg { return &viciMsg{values: map[string]any{}} }

func (m *viciMsg) set(k string, v any) {
	if _, ok := m.values[k]; !ok {
		m.keys = append(m.keys, k)
	}
	m.values[k] = v
}

// str is the string value k, or "".
func (m *viciMsg) str(k string) string {
	s, _ := m.values[k].(string)
	return s
}

// list is the list value k.
func (m *viciMsg) list(k string) []string {
	l, _ := m.values[k].([]string)
	return l
}

// section is the section k, or nil.
func (m *viciMsg) section(k string) *viciMsg {
	s, _ := m.values[k].(*viciMsg)
	return s
}

// encode writes the message's elements.
func (m *viciMsg) encode(b []byte) []byte {
	for _, k := range m.keys {
		switch v := m.values[k].(type) {
		case string:
			b = append(b, viciKeyValue, byte(len(k)))
			b = append(b, k...)
			b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
			b = append(b, v...)
		case []string:
			b = append(b, viciListStart, byte(len(k)))
			b = append(b, k...)
			for _, it := range v {
				b = append(b, viciListItem)
				b = binary.BigEndian.AppendUint16(b, uint16(len(it)))
				b = append(b, it...)
			}
			b = append(b, viciListEnd)
		case *viciMsg:
			b = append(b, viciSectionStart, byte(len(k)))
			b = append(b, k...)
			b = v.encode(b)
			b = append(b, viciSectionEnd)
		}
	}
	return b
}

var errViciMessage = errors.New("vici: malformed message")

// decodeVici reads a message's elements.
func decodeVici(b []byte) (*viciMsg, error) {
	root := newViciMsg()
	stack := []*viciMsg{root}
	var list []string
	var listKey string
	inList := false
	name := func() (string, error) {
		if len(b) < 1 || len(b) < 1+int(b[0]) {
			return "", errViciMessage
		}
		n := string(b[1 : 1+int(b[0])])
		b = b[1+int(b[0]):]
		return n, nil
	}
	value := func() (string, error) {
		if len(b) < 2 {
			return "", errViciMessage
		}
		l := int(binary.BigEndian.Uint16(b))
		if len(b) < 2+l {
			return "", errViciMessage
		}
		v := string(b[2 : 2+l])
		b = b[2+l:]
		return v, nil
	}
	for len(b) > 0 {
		t := b[0]
		b = b[1:]
		cur := stack[len(stack)-1]
		switch {
		case inList && t == viciListItem:
			v, err := value()
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		case inList && t == viciListEnd:
			cur.set(listKey, list)
			inList, list = false, nil
		case inList:
			return nil, errViciMessage
		case t == viciSectionStart:
			n, err := name()
			if err != nil {
				return nil, err
			}
			s := newViciMsg()
			cur.set(n, s)
			stack = append(stack, s)
		case t == viciSectionEnd:
			if len(stack) == 1 {
				return nil, errViciMessage
			}
			stack = stack[:len(stack)-1]
		case t == viciKeyValue:
			n, err := name()
			if err != nil {
				return nil, err
			}
			v, err := value()
			if err != nil {
				return nil, err
			}
			cur.set(n, v)
		case t == viciListStart:
			n, err := name()
			if err != nil {
				return nil, err
			}
			listKey, list, inList = n, []string{}, true
		default:
			return nil, errViciMessage
		}
	}
	if len(stack) != 1 || inList {
		return nil, errViciMessage
	}
	return root, nil
}

// viciConn is a connection to a charon's VICI socket.
type viciConn struct {
	c net.Conn
	r *bufio.Reader
}

func dialVici(ctx context.Context, socket string) (*viciConn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	} else {
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	}
	return &viciConn{c: c, r: bufio.NewReader(c)}, nil
}

func (v *viciConn) Close() error { return v.c.Close() }

func (v *viciConn) send(typ byte, name string, m *viciMsg) error {
	p := []byte{typ}
	if name != "" {
		p = append(p, byte(len(name)))
		p = append(p, name...)
	}
	if m != nil {
		p = m.encode(p)
	}
	hdr := binary.BigEndian.AppendUint32(nil, uint32(len(p)))
	_, err := v.c.Write(append(hdr, p...))
	return err
}

// read is the next packet: its type, its name (events) and message.
func (v *viciConn) read() (byte, string, *viciMsg, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(v.r, hdr[:]); err != nil {
		return 0, "", nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n < 1 || n > viciMaxPacket {
		return 0, "", nil, fmt.Errorf("vici: packet of %d bytes", n)
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(v.r, p); err != nil {
		return 0, "", nil, err
	}
	typ, p := p[0], p[1:]
	name := ""
	if typ == viciEvent {
		if len(p) < 1 || len(p) < 1+int(p[0]) {
			return 0, "", nil, errViciMessage
		}
		name, p = string(p[1:1+int(p[0])]), p[1+int(p[0]):]
	}
	m, err := decodeVici(p)
	return typ, name, m, err
}

// command sends a command and returns its response, passing the events
// it streams (registered as stream) to each.
func (v *viciConn) command(cmd string, req *viciMsg, stream string, each func(*viciMsg)) (*viciMsg, error) {
	if stream != "" {
		if err := v.send(viciEventRegister, stream, nil); err != nil {
			return nil, err
		}
		if typ, _, _, err := v.read(); err != nil {
			return nil, err
		} else if typ != viciEventConfirm {
			return nil, fmt.Errorf("vici: event %s refused", stream)
		}
	}
	if err := v.send(viciCmdRequest, cmd, req); err != nil {
		return nil, err
	}
	for {
		typ, name, m, err := v.read()
		if err != nil {
			return nil, err
		}
		switch typ {
		case viciEvent:
			if name == stream && each != nil {
				each(m)
			}
		case viciCmdResponse:
			if m.str("success") == "no" {
				return m, fmt.Errorf("vici %s: %s", cmd, m.str("errmsg"))
			}
			return m, nil
		case viciCmdUnknown:
			return nil, fmt.Errorf("vici: unknown command %s", cmd)
		default:
			return nil, fmt.Errorf("vici: unexpected packet type %d", typ)
		}
	}
}
