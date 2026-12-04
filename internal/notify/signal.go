// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Signal is a target's Signal messages: through the signal-cli REST API
// server at URL (bbernhard/signal-cli-rest-api), from the account Number,
// to Recipients (numbers or group ids).
type Signal struct {
	URL        string
	Number     string
	Recipients []string
}

// signalNumber is a phone number in international form.
var signalNumber = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)

// ValidSignalNumber tells whether n is a number in international form.
func ValidSignalNumber(n string) bool { return signalNumber.MatchString(n) }

// ValidSignalRecipient tells whether r is a number or a group id.
func ValidSignalRecipient(r string) bool {
	if g, ok := strings.CutPrefix(r, "group."); ok {
		return g != "" && !strings.ContainsAny(g, " \t\r\n")
	}
	return ValidSignalNumber(r)
}

// signalClient sends; a variable for tests.
var signalClient = &http.Client{
	Timeout: 30 * time.Second,
	// Never follow a redirect: the message goes to the server named alone.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// SendSignal sends one message through the server's POST /v2/send.
func SendSignal(ctx context.Context, s Signal, text string) error {
	body, err := json.Marshal(map[string]any{"message": text, "number": s.Number, "recipients": s.Recipients})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(s.URL, "/")+"/v2/send", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := signalClient.Do(req)
	if err != nil {
		return fmt.Errorf("signal: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 == 2 {
		return nil
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	var e struct {
		Error string `json:"error"`
	}
	text = strings.TrimSpace(string(msg))
	if json.Unmarshal(msg, &e) == nil && e.Error != "" {
		text = e.Error
	}
	return fmt.Errorf("signal: the server answered %s: %s", resp.Status, text)
}
