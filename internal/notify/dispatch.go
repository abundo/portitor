// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package notify

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"time"

	"github.com/abundo/portitor/internal/events"
)

// Batching and retries.
const (
	// BatchWait: a target's events are gathered this long into one
	// message, so a burst (a failover, an interface flapping) is one mail.
	BatchWait = 30 * time.Second
	// RetryMax is the longest wait between attempts of a target that
	// failed; the first is BatchWait, doubled each time.
	RetryMax = 30 * time.Minute
	// QueueMax events wait per target; beyond it the oldest go.
	QueueMax = 1000
)

// Sender sends a target's items as one message.
type Sender func(ctx context.Context, cfg *Config, t Target, items []Item) error

// Send is the Sender of the target kinds there are: email, Signal and Telegram.
func Send(ctx context.Context, cfg *Config, t Target, items []Item) error {
	switch {
	case t.Email != nil:
		ms, ok := cfg.MailServers[t.Email.MailServer]
		if !ok {
			return errors.New("no mail server " + t.Email.MailServer)
		}
		if t.Email.From != "" {
			ms.From = t.Email.From
		}
		return SendMail(ctx, ms, t.Email.To, Subject(items), Body(items))
	case t.Signal != nil:
		return SendSignal(ctx, *t.Signal, Subject(items)+"\n\n"+Body(items))
	case t.Telegram != nil:
		return SendTelegram(ctx, *t.Telegram, Subject(items)+"\n\n"+Body(items))
	}
	return errors.New("the target has nothing to send to")
}

// queue is a target's waiting items.
type queue struct {
	items   []Item
	dropped int
	next    time.Time // the next attempt
	wait    time.Duration
	failing bool
}

// Dispatcher queues items per target and sends them in batches.
type Dispatcher struct {
	mu     sync.Mutex
	queues map[string]*queue
	send   Sender
	now    func() time.Time
	// result is told of each attempt: err nil after one that failed is the
	// target working again (notify.failed raised and cleared from it).
	result func(target string, err error)
}

// NewDispatcher sends with send and tells result of failures and recoveries.
func NewDispatcher(send Sender, result func(target string, err error)) *Dispatcher {
	return &Dispatcher{queues: map[string]*queue{}, send: send, now: time.Now, result: result}
}

// Add queues it for targets.
func (d *Dispatcher) Add(it Item, targets []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, t := range targets {
		q := d.queues[t]
		if q == nil {
			q = &queue{}
			d.queues[t] = q
		}
		if len(q.items) == 0 && !q.failing {
			q.next = d.now().Add(BatchWait)
		}
		q.items = append(q.items, it)
		if len(q.items) > QueueMax {
			q.dropped += len(q.items) - QueueMax
			q.items = q.items[len(q.items)-QueueMax:]
		}
	}
}

// Flush sends what is due under cfg; a target no longer configured (or
// disabled) has its queue dropped.
func (d *Dispatcher) Flush(ctx context.Context, cfg *Config) {
	now := d.now()
	type job struct {
		name  string
		items []Item
	}
	var jobs []job
	d.mu.Lock()
	for name, q := range d.queues {
		t, ok := cfg.Targets[name]
		if !ok || !t.Enabled {
			delete(d.queues, name)
			continue
		}
		if len(q.items) == 0 || now.Before(q.next) {
			continue
		}
		items := q.items
		if q.dropped > 0 {
			items = append([]Item{{Event: droppedEvent(q.dropped, now)}}, items...)
		}
		jobs = append(jobs, job{name, items})
		q.items, q.dropped = nil, 0
	}
	d.mu.Unlock()

	for _, j := range jobs {
		sctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		err := d.send(sctx, cfg, cfg.Targets[j.name], j.items)
		cancel()
		d.mu.Lock()
		q := d.queues[j.name]
		if q == nil {
			q = &queue{}
			d.queues[j.name] = q
		}
		was := q.failing
		if err != nil {
			// Put them back in front, for the next attempt.
			q.items = append(j.items, q.items...)
			if len(q.items) > QueueMax {
				q.dropped += len(q.items) - QueueMax
				q.items = q.items[len(q.items)-QueueMax:]
			}
			q.wait = min(max(q.wait*2, BatchWait), RetryMax)
			q.next = d.now().Add(q.wait)
			q.failing = true
		} else {
			q.wait, q.failing = 0, false
			if len(q.items) > 0 {
				q.next = d.now().Add(BatchWait)
			}
		}
		d.mu.Unlock()
		if d.result != nil && (err != nil || was) {
			d.result(j.name, err)
		}
	}
}

// Pending counts the items waiting for target.
func (d *Dispatcher) Pending(target string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	if q := d.queues[target]; q != nil {
		return len(q.items)
	}
	return 0
}

// droppedEvent says how many events a full queue let go.
func droppedEvent(n int, now time.Time) events.Event {
	return events.Event{Time: now, Kind: "notify.failed", Severity: events.Warning,
		Message: strconv.Itoa(n) + " older events were not sent: too many waited while the target failed"}
}
