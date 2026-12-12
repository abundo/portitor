// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agentapi

import "github.com/abundo/portitor/internal/fwconfig"

// NICRenameRequest is POST /v1/nics/rename: the configuration may name the
// NIC with the MAC address Name (and From, its name now, for a rollback).
// The NIC is renamed by the apply of a document that names it so.
type NICRenameRequest struct {
	MAC  string `json:"mac"`
	From string `json:"from,omitempty"`
	Name string `json:"name"`
}

// NICNamesResponse is GET /v1/nics/names and POST /v1/nics/rename's
// answer: the host's NICs' names.
type NICNamesResponse struct {
	Names []fwconfig.NICName `json:"names"`
}
