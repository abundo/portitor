// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package confcheck

import (
	"net/mail"

	"github.com/abundo/portitor/internal/datastore"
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
	var errs []error
	ms, to := e.LeafAt("email/mail-server"), e.LeafListAt("email/to")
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

func checkNotifyRule(c *Ctx, e *datastore.Node) []error {
	if len(e.LeafListAt("target")) == 0 {
		return []error{fail("a rule needs a target to send to")}
	}
	return nil
}
