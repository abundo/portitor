// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package fwconfig

import "time"

// Integrity is how the agent checks the firewall's files (see
// dev/design-integrity.md): the files it rendered against what its last
// apply wrote. Absent from a document: on, with the default intervals.
type Integrity struct {
	// Off turns the checks off.
	Off bool `json:"off,omitempty"`
	// RenderedMinutes is how often the rendered files are checked
	// (0: DefaultIntegrityRenderedMinutes).
	RenderedMinutes int `json:"rendered_minutes,omitempty"`
	// PackageHours is how often the packaged files, Portitor's own files
	// and the installed packages are checked (0: DefaultIntegrityPackageHours).
	PackageHours int `json:"package_hours,omitempty"`
}

// DefaultIntegrityPackageHours is the package checks' interval when none
// is set.
const DefaultIntegrityPackageHours = 24

// MaxIntegrityPackageHours is the longest: a week.
const MaxIntegrityPackageHours = 168

// PackageInterval is the interval between the package checks; zero when
// the checks are off.
func (i *Integrity) PackageInterval() time.Duration {
	switch {
	case i == nil:
		return DefaultIntegrityPackageHours * time.Hour
	case i.Off:
		return 0
	case i.PackageHours == 0:
		return DefaultIntegrityPackageHours * time.Hour
	}
	return time.Duration(i.PackageHours) * time.Hour
}

// DefaultIntegrityRenderedMinutes is the rendered files' check interval
// when none is set.
const DefaultIntegrityRenderedMinutes = 5

// MaxIntegrityRenderedMinutes is the longest interval: a day.
const MaxIntegrityRenderedMinutes = 1440

// RenderedInterval is the interval between checks of the rendered files;
// zero when the checks are off.
func (i *Integrity) RenderedInterval() time.Duration {
	switch {
	case i == nil:
		return DefaultIntegrityRenderedMinutes * time.Minute
	case i.Off:
		return 0
	case i.RenderedMinutes == 0:
		return DefaultIntegrityRenderedMinutes * time.Minute
	}
	return time.Duration(i.RenderedMinutes) * time.Minute
}

func (v *validator) integrity(i *Integrity) {
	if i == nil {
		return
	}
	if i.RenderedMinutes < 0 || i.RenderedMinutes > MaxIntegrityRenderedMinutes {
		v.addf("integrity: the rendered files' check interval must be 1 to %d minutes", MaxIntegrityRenderedMinutes)
	}
	if i.PackageHours < 0 || i.PackageHours > MaxIntegrityPackageHours {
		v.addf("integrity: the package checks' interval must be 1 to %d hours", MaxIntegrityPackageHours)
	}
}
