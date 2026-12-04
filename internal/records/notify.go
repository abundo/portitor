// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package records

import (
	"encoding/json"
	"errors"
	"os"

	"github.com/abundo/portitor/internal/datastore"
)

// notifyFile holds the notifications' journal cursors by firewall.
const notifyFile = "notify.json"

func (g *Files) NotifyCursors() (map[string]string, error) {
	defer g.files.begin()()
	b := g.files.notify
	if g.files.dir != "" {
		var err error
		b, err = os.ReadFile(g.files.path(notifyFile))
		if errors.Is(err, os.ErrNotExist) {
			return map[string]string{}, nil
		}
		if err != nil {
			return nil, err
		}
	}
	c := map[string]string{}
	if b == nil {
		return c, nil
	}
	return c, json.Unmarshal(b, &c)
}

func (g *Files) SetNotifyCursors(c map[string]string) error {
	end, err := g.files.beginWrite()
	if err != nil {
		return err
	}
	defer end()
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if g.files.dir == "" {
		g.files.notify = b
		return nil
	}
	return datastore.WriteFile(g.files.path(notifyFile), b)
}
