// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agentapi

import "time"

// IntegrityResponse is GET /v1/integrity: the agent's checks of the files
// it wrote (see dev/design-integrity.md).
type IntegrityResponse struct {
	// Enabled is false when the checks are off (or the agent is a dry run).
	Enabled bool `json:"enabled"`
	// IntervalSeconds is the time between two checks of the rendered files.
	IntervalSeconds int64      `json:"interval_seconds"`
	LastCheck       *time.Time `json:"last_check,omitempty"`
	// Files is how many files the checks cover.
	Files int `json:"files"`
	// Findings are the files that differ now.
	Findings []IntegrityFinding `json:"findings"`
	// Events are the latest changes of the findings, newest first.
	Events []IntegrityEvent `json:"events"`
	// PackageIntervalSeconds is the time between two package checks
	// (packaged files, Portitor's files, installed packages).
	PackageIntervalSeconds int64      `json:"package_interval_seconds"`
	LastPackageCheck       *time.Time `json:"last_package_check,omitempty"`
	// PackageError is why the last package check failed.
	PackageError string `json:"package_error,omitempty"`
	// Updating is set while an update runs (install.py, the Debian
	// upgrade): the package checks wait for its end.
	Updating bool `json:"updating,omitempty"`
	// Watching is set while the agent watches the checked files for
	// changes (fanotify), checking a change within seconds; without it
	// (WatchError says why) the checks only run at their intervals.
	Watching   bool   `json:"watching"`
	WatchError string `json:"watch_error,omitempty"`
	// Acknowledged are the changes accepted as intended, raising nothing
	// until the file changes again.
	Acknowledged []IntegrityAck `json:"acknowledged"`
}

// IntegrityAck is a change accepted as intended.
type IntegrityAck struct {
	Path  string `json:"path"`
	Class string `json:"class"`
	// SHA256 is the file's checksum as accepted; empty for a missing file.
	SHA256  string    `json:"sha256,omitempty"`
	User    string    `json:"user"`
	Time    time.Time `json:"time"`
	Comment string    `json:"comment,omitempty"`
}

// IntegrityAcknowledge is POST /v1/integrity/acknowledge: accept a
// finding of class packaged, portitor or packages as intended.
type IntegrityAcknowledge struct {
	Path    string `json:"path"`
	User    string `json:"user"`
	Comment string `json:"comment,omitempty"`
}

// IntegrityFinding is a file that differs from what it should be.
type IntegrityFinding struct {
	Path string `json:"path"`
	// Class is what the file is compared with: rendered (what the agent's
	// last apply wrote), packaged (its Debian package's checksum),
	// portitor (Portitor's files as the last update left them) or
	// packages (the installed packages; path "packages").
	Class string `json:"class"`
	// Kind is modified, missing, mode, or changed (packages).
	Kind      string    `json:"kind"`
	FirstSeen time.Time `json:"first_seen"`
	// Detail says how it differs: a unified diff (rendered files that hold
	// no secret), or the expected and found checksum or mode.
	Detail string `json:"detail,omitempty"`
}

// IntegrityEvent is a finding that appeared, changed or was resolved.
type IntegrityEvent struct {
	Time time.Time `json:"time"`
	Path string    `json:"path"`
	// Event is found, changed, resolved, overwritten (an apply wrote
	// the file back over a change), acknowledged, or rebaselined (an
	// update's changes taken as the new baseline).
	Event string `json:"event"`
	Kind  string `json:"kind,omitempty"`
}
