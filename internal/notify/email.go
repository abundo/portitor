// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package notify

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// SendMail sends one plain-text message through ms to every address of to.
func SendMail(ctx context.Context, ms MailServer, to []string, subject, body string) error {
	if ms.Server == "" || ms.From == "" || len(to) == 0 {
		return errors.New("the mail server, its sender address and a recipient are needed")
	}
	msg, err := Message(ms.From, to, subject, body, time.Now())
	if err != nil {
		return err
	}
	port := ms.Port
	if port == 0 {
		port = 587
	}
	addr := net.JoinHostPort(ms.Server, strconv.Itoa(port))
	d := net.Dialer{Timeout: 20 * time.Second}
	var conn net.Conn
	tlsCfg := &tls.Config{ServerName: ms.Server, MinVersion: tls.VersionTLS12}
	if ms.Security == "tls" {
		conn, err = (&tls.Dialer{NetDialer: &d, Config: tlsCfg}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(time.Minute))
	}
	c, err := smtp.NewClient(conn, ms.Server)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Hello("portitor"); err != nil {
		return err
	}
	if ms.Security == "" || ms.Security == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("the mail server doesn't offer STARTTLS")
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			return err
		}
	}
	if ms.Username != "" {
		// net/smtp's PlainAuth refuses an unencrypted connection but to
		// localhost, which is what security none is for.
		if err := c.Auth(smtp.PlainAuth("", ms.Username, ms.Password, ms.Server)); err != nil {
			return fmt.Errorf("login: %w", err)
		}
	}
	if err := c.Mail(ms.From); err != nil {
		return err
	}
	for _, r := range to {
		if err := c.Rcpt(r); err != nil {
			return fmt.Errorf("%s: %w", r, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// Message is the mail as sent: headers (the subject encoded when not
// ASCII) and the body as UTF-8 text with CRLF line ends.
func Message(from string, to []string, subject, body string, now time.Time) ([]byte, error) {
	if _, err := mail.ParseAddress(from); err != nil {
		return nil, fmt.Errorf("sender %q: %w", from, err)
	}
	for _, r := range to {
		if _, err := mail.ParseAddress(r); err != nil {
			return nil, fmt.Errorf("recipient %q: %w", r, err)
		}
	}
	clean := func(s string) string { return strings.NewReplacer("\r", " ", "\n", " ").Replace(s) }
	var b strings.Builder
	b.WriteString("From: " + clean(from) + "\r\n")
	b.WriteString("To: " + clean(strings.Join(to, ", ")) + "\r\n")
	b.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", clean(subject)) + "\r\n")
	b.WriteString("Date: " + now.Format(time.RFC1123Z) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n")
	b.WriteString("Auto-Submitted: auto-generated\r\n\r\n")
	// smtp's DATA writer dot-stuffs the lines.
	for _, l := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		b.WriteString(l + "\r\n")
	}
	return []byte(b.String()), nil
}
