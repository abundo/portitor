// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package confcheck

import (
	"net/mail"

	"github.com/abundo/portitor/internal/datastore"
	"github.com/abundo/portitor/internal/notify"
)

// The notifications' mail servers, targets and rules
// (dev/design-notifications.md, phase 2).

func init() {
	register("/notifications/mail-server", hook{check: checkMailServer})
	register("/notifications/target", hook{check: checkNotifyTarget})
	register("/notifications/rule", hook{check: checkNotifyRule})
}

func checkMailServer(c *Ctx, e *datastore.Node) []error {
	var errs []error
	if f := e.Leaf("from"); f == "" {
		errs = append(errs, fail("from: the sender address is needed"))
	} else if _, err := mail.ParseAddress(f); err != nil {
		errs = append(errs, fail("from: %q is no email address", f))
	}
	if e.Leaf("security") == "none" && e.Leaf("username") != "" {
		errs = append(errs, fail("a login needs an encrypted connection: security starttls or tls"))
	}
	return errs
}

func checkNotifyTarget(c *Ctx, e *datastore.Node) []error {
	ms, to := e.LeafAt("email/mail-server"), e.LeafListAt("email/to")
	u, n, rs := e.LeafAt("signal/url"), e.LeafAt("signal/number"), e.LeafListAt("signal/recipients")
	k, chats := e.LeafAt("telegram/bot-token"), e.LeafListAt("telegram/chats")
	email, signal, telegram := ms != "" || len(to) > 0, u != "" || n != "" || len(rs) > 0, k != "" || len(chats) > 0
	switch {
	case btoi(email)+btoi(signal)+btoi(telegram) > 1:
		return []error{fail("a target sends by one of email, Signal and Telegram, not several")}
	case signal:
		return checkSignalTarget(u, n, rs)
	case telegram:
		return checkTelegramTarget(k, chats)
	}
	var errs []error
	if ms == "" {
		errs = append(errs, fail("email: a mail server is needed"))
	}
	if len(to) == 0 {
		errs = append(errs, fail("email: an address to send to is needed"))
	}
	for _, a := range to {
		if _, err := mail.ParseAddress(a); err != nil {
			errs = append(errs, fail("email to: %q is no email address", a))
		}
	}
	return errs
}

func checkSignalTarget(u, n string, rs []string) []error {
	var errs []error
	if u == "" {
		errs = append(errs, fail("signal: the URL of the signal-cli REST server is needed"))
	}
	if n == "" {
		errs = append(errs, fail("signal: the number it sends from is needed"))
	} else if !notify.ValidSignalNumber(n) {
		errs = append(errs, fail("signal number: %q is no phone number in international form (+46701234567)", n))
	}
	if len(rs) == 0 {
		errs = append(errs, fail("signal: a recipient is needed"))
	}
	for _, r := range rs {
		if !notify.ValidSignalRecipient(r) {
			errs = append(errs, fail("signal recipients: %q is no phone number in international form or group id (group.<id>)", r))
		}
	}
	return errs
}

func checkTelegramTarget(k string, chats []string) []error {
	var errs []error
	if k == "" {
		errs = append(errs, fail("telegram: the bot's token is needed"))
	} else if !notify.ValidTelegramToken(k) {
		errs = append(errs, fail("telegram bot-token: not a bot token as @BotFather gives it (123456789:AA...)"))
	}
	if len(chats) == 0 {
		errs = append(errs, fail("telegram: a chat is needed"))
	}
	for _, c := range chats {
		if !notify.ValidTelegramChat(c) {
			errs = append(errs, fail("telegram chats: %q is no chat id or @channel name", c))
		}
	}
	return errs
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func checkNotifyRule(c *Ctx, e *datastore.Node) []error {
	if len(e.LeafListAt("target")) == 0 {
		return []error{fail("a rule needs a target to send to")}
	}
	return nil
}
