// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"context"
	"time"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/events"
)

// haEventGrace: after the agent starts, the peer and the witness have this
// long to be heard before their alarms are raised.
const haEventGrace = 30 * time.Second

// haWitnessQuiet: the active host's witness is lost after this long
// without its vote (renewed every second; web's haWitnessQuiet).
const haWitnessQuiet = 10 * time.Second

// haAlarms are the cluster's conditions as alarms, from its status.
type haAlarms struct {
	start time.Time
}

// check sets the cluster's alarms from st (nil outside a pair: all
// cleared). witness: the pair has an external witness.
func (x haAlarms) check(ev *events.Store, st *agentapi.HAStatus, witness bool, now time.Time) {
	if ev == nil {
		return
	}
	inPair := st != nil
	settled := now.Sub(x.start) > haEventGrace
	fenced := inPair && (st.State == agentapi.HAFenced || st.State == agentapi.HAStale)
	why := "neither the other host nor the witness is heard"
	if inPair && st.State == agentapi.HAStale {
		why = "the other host was promoted"
	}
	ev.Set(fenced && settled, "ha.fenced", "", "", "This host is fenced: "+why, "This host is no longer fenced", nil)
	ev.Set(inPair && settled && !st.PeerAlive, "ha.peer-lost", "", "",
		"The cluster's other host is not heard", "The cluster's other host is heard again", nil)
	quiet := st != nil && st.State == agentapi.HAActive && witness &&
		(st.WitnessSeen == nil || now.Sub(*st.WitnessSeen) > haWitnessQuiet)
	ev.Set(quiet && settled, "ha.witness-lost", "", "",
		"The cluster's witness is not heard: failover is by hand only", "The cluster's witness is heard again", nil)
}

// watchEvents sets the cluster's alarms every second.
func (h *haManager) watchEvents(ctx context.Context) {
	x := haAlarms{start: time.Now()}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		h.mu.Lock()
		inPair := h.cfg != nil
		witness := inPair && h.cfg.WitnessSecret != ""
		h.mu.Unlock()
		var st *agentapi.HAStatus
		if inPair {
			st = h.status()
		}
		x.check(h.events, st, witness, time.Now())
	}
}
