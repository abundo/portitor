// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package dyndns

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// RRKey names an RRset a client wrote: Name an FQDN in lower case, Type
// upper case.
type RRKey struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

func keyOf(name, typ string) RRKey {
	return RRKey{Name: strings.ToLower(name), Type: strings.ToUpper(typ)}
}

func (k RRKey) String() string { return k.Name + " " + k.Type }

// Keys are the RRsets cfg's records are.
func (cfg *Config) Keys() []RRKey {
	var out []RRKey
	for _, r := range cfg.Records {
		if k := keyOf(r.Name, r.Type); !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	return out
}

// errCantDelete is a provider whose API deletes no records.
var errCantDelete = errors.New("the provider's API can't delete records")

// own records keys among the RRsets the client wrote, saved before the
// UPDATE that writes them, so one whose answer is lost is still known.
func (c *Client) own(keys []RRKey) error {
	n := len(c.owned)
	for _, k := range keys {
		if !slices.Contains(c.owned, k) {
			c.owned = append(c.owned, k)
		}
	}
	if len(c.owned) == n {
		return nil
	}
	return c.saveOwned()
}

func (c *Client) saveOwned() error {
	slices.SortFunc(c.owned, func(a, b RRKey) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Type, b.Type))
	})
	if c.env.SaveOwned == nil {
		return nil
	}
	if err := c.env.SaveOwned(slices.Clone(c.owned)); err != nil {
		return fmt.Errorf("keep the records written: %w", err)
	}
	return nil
}

// removeStale deletes the RRsets the client wrote that keep doesn't hold.
// One another client claims is forgotten, not deleted.
func (c *Client) removeStale(ctx context.Context, keep []RRKey) error {
	var kept, stale []RRKey
	forgot := false
	for _, k := range c.owned {
		switch {
		case slices.Contains(keep, k):
			kept = append(kept, k)
		case c.env.Claimed != nil && c.env.Claimed(k):
			c.log.Info("dyndns record now kept by another DNS update client", "name", k.Name, "type", k.Type)
			forgot = true
		default:
			stale = append(stale, k)
		}
	}
	if len(stale) > 0 {
		for _, k := range stale {
			c.log.Info("dyndns will remove record no longer configured", "name", k.Name, "type", k.Type)
		}
		err := c.backend.remove(ctx, stale)
		switch {
		case errors.Is(err, errCantDelete):
			c.log.Warn("dyndns records left in place", "provider", c.cfg.Provider, "err", err)
		case err != nil:
			// Those not deleted stay known, to be tried again.
			return fmt.Errorf("remove records no longer configured: %w", err)
		default:
			c.log.Info("dyndns removed records no longer configured", "count", len(stale))
		}
	} else if !forgot {
		return nil
	}
	c.owned = kept
	return c.saveOwned()
}

// Cleanup deletes every RRset the client wrote, for a client taken out of
// the configuration.
func (c *Client) Cleanup(ctx context.Context) error {
	return c.removeStale(ctx, nil)
}
