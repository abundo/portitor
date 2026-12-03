// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// errNoCarrier is the cause of an exchange cancelled because its
// interface lost its carrier.
var errNoCarrier = errors.New("interface lost its carrier")

// carrierGate keeps a DHCP client from sending without a carrier: the
// client asks hasCarrier before an exchange and waits for wake when there
// is none, and the exchange runs under exchangeCtx, which the watch
// cancels when the carrier goes, so a carrier coming back starts a new
// exchange at once instead of after nclient's retry timers.
type carrierGate struct {
	nsName, iface string
	mu            sync.Mutex
	lost          chan struct{} // closed when the carrier goes
}

func newCarrierGate(nsName, iface string) *carrierGate {
	return &carrierGate{nsName: nsName, iface: iface, lost: make(chan struct{})}
}

// exchangeCtx is ctx cancelled with errNoCarrier when the carrier goes.
// Take it before hasCarrier, so a loss in between is not missed.
func (g *carrierGate) exchangeCtx(ctx context.Context) (context.Context, func()) {
	g.mu.Lock()
	lost := g.lost
	g.mu.Unlock()
	c, cancel := context.WithCancelCause(ctx)
	go func() {
		select {
		case <-lost:
			cancel(errNoCarrier)
		case <-c.Done():
		}
	}()
	return c, func() { cancel(nil) }
}

func (g *carrierGate) carrierLost() {
	g.mu.Lock()
	close(g.lost)
	g.lost = make(chan struct{})
	g.mu.Unlock()
}

// hasCarrier looks the interface up now: false when it is missing or has
// no carrier; true when netlink can't tell, so the client tries anyway.
func (g *carrierGate) hasCarrier() bool {
	h, err := netlinkHandle(g.nsName)
	if err != nil {
		return true
	}
	defer h.Close()
	link, err := h.LinkByName(g.iface)
	if err != nil {
		var nf netlink.LinkNotFoundError
		return !errors.As(err, &nf)
	}
	return link.Attrs().RawFlags&unix.IFF_LOWER_UP != 0
}

// carrierRecheck is how often a client without a carrier looks again,
// in case a link event was missed.
const carrierRecheck = 10 * time.Second

// noCarrier marks a client's lease state while it waits for a carrier;
// a bound lease stays bound (its address stays until it expires).
func noCarrier(l *Lease) {
	if l.State != "bound" {
		l.State = "no carrier"
	}
}

// lostByCarrier reports whether ctx, from exchangeCtx, ended because the
// carrier went.
func lostByCarrier(ctx context.Context) bool {
	return errors.Is(context.Cause(ctx), errNoCarrier)
}

// watch signals wake each time the interface gets a carrier
// (IFF_LOWER_UP) and cancels the exchange in progress when it loses it,
// until ctx is done. It subscribes again when the subscription fails.
func (g *carrierGate) watch(ctx context.Context, wake chan<- struct{}, log *slog.Logger) {
	for {
		err := g.subscribe(ctx, wake)
		if ctx.Err() != nil {
			return
		}
		log.Warn("link events", "err", err)
		if !sleepCtx(ctx, 5*time.Second) {
			return
		}
		notify(wake) // a carrier may have come up meanwhile
	}
}

// carrierCame reports whether a link update with flags is iface getting
// its carrier, given what was known before (known false: the interface
// was missing).
func carrierCame(known, up bool, flags uint32) bool {
	return flags&unix.IFF_LOWER_UP != 0 && !(known && up)
}

// carrierWent reports whether a link update with flags is iface losing
// its carrier.
func carrierWent(known, up bool, flags uint32) bool {
	return known && up && flags&unix.IFF_LOWER_UP == 0
}

func (g *carrierGate) subscribe(ctx context.Context, wake chan<- struct{}) error {
	h, err := netlinkHandle(g.nsName)
	if err != nil {
		return err
	}
	defer h.Close()
	var opts netlink.LinkSubscribeOptions
	if g.nsName != "" {
		ns, err := netns.GetFromName(g.nsName)
		if err != nil {
			return err
		}
		opts.Namespace = &ns
	}
	updates := make(chan netlink.LinkUpdate)
	done := make(chan struct{})
	err = netlink.LinkSubscribeWithOptions(updates, done, opts)
	if opts.Namespace != nil {
		opts.Namespace.Close() // only needed to open the socket
	}
	if err != nil {
		return err
	}
	defer func() {
		close(done)
		for range updates { // the reader closes it when it stops
		}
	}()
	// The state now, looked up after subscribing so no change is missed.
	known, up := false, false
	if link, err := h.LinkByName(g.iface); err == nil {
		known, up = true, link.Attrs().RawFlags&unix.IFF_LOWER_UP != 0
	}
	if up {
		notify(wake) // it may have come before the subscription
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case u, ok := <-updates:
			if !ok {
				return errors.New("subscription closed")
			}
			if u.Link == nil || u.Link.Attrs().Name != g.iface {
				continue
			}
			if u.Header.Type == unix.RTM_DELLINK {
				if known && up {
					g.carrierLost()
				}
				known, up = false, false
				continue
			}
			if carrierCame(known, up, u.Flags) {
				notify(wake)
			} else if carrierWent(known, up, u.Flags) {
				g.carrierLost()
			}
			known, up = true, u.Flags&unix.IFF_LOWER_UP != 0
		}
	}
}
