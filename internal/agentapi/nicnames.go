// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agentapi

import "github.com/abundo/portitor/internal/fwconfig"

// NICRenameRequest is POST /v1/nics/rename: the NIC with the MAC address
// gets the name at the next boot (a .link file); Name "" takes its name
// away, so it keeps its kernel name.
type NICRenameRequest struct {
	MAC  string `json:"mac"`
	Name string `json:"name"`
}

// NICNamesResponse is GET /v1/nics/names and POST /v1/nics/rename's
// answer: every NIC name the host gives at boot.
type NICNamesResponse struct {
	Names []fwconfig.NICName `json:"names"`
}
