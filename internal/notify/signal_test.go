// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSendSignal(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v2/send" {
			http.Error(w, `{"error":"wrong path"}`, http.StatusNotFound)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
		if got["number"] == "+46700000000" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"User +46700000000 is not registered."}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"timestamp":"1"}`))
	}))
	defer srv.Close()
	s := Signal{URL: srv.URL + "/", Number: "+46701234567", Recipients: []string{"+46709876543", "group.abc="}}
	if err := SendSignal(context.Background(), s, "hello"); err != nil {
		t.Fatal(err)
	}
	if got["message"] != "hello" || len(got["recipients"].([]any)) != 2 {
		t.Errorf("sent %v", got)
	}
	s.Number = "+46700000000"
	err := SendSignal(context.Background(), s, "hello")
	if err == nil || !strings.Contains(err.Error(), "not registered") {
		t.Errorf("error %v, want the server's", err)
	}
}

func TestSignalRecipient(t *testing.T) {
	for r, want := range map[string]bool{
		"+46701234567": true, "group.YWJj": true, "46701234567": false,
		"+0123456789": false, "group.": false, "group.a b": false, "": false,
	} {
		if ValidSignalRecipient(r) != want {
			t.Errorf("%q: %v, want %v", r, !want, want)
		}
	}
}
