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
	"unicode/utf8"
)

func TestSendTelegram(t *testing.T) {
	const token = "123456:ABCdefGHIjklMNOpqrSTUvwxYZ_0123456"
	var got []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/bot"+token+"/sendMessage" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"ok":false,"description":"Not Found"}`))
			return
		}
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		got = append(got, m)
		if m["chat_id"] == "-100" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"description":"Bad Request: chat not found"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":{}}`))
	}))
	defer srv.Close()
	old := telegramAPI
	telegramAPI = srv.URL
	defer func() { telegramAPI = old }()

	tg := Telegram{BotToken: token, Chats: []string{"12345", "@ops_channel"}}
	if err := SendTelegram(context.Background(), tg, strings.Repeat("é", 5000)); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[1]["chat_id"] != "@ops_channel" || utf8.RuneCountInString(got[0]["text"].(string)) != telegramMax {
		t.Errorf("sent %d messages", len(got))
	}
	tg.Chats = []string{"-100", "12345"}
	err := SendTelegram(context.Background(), tg, "hi")
	if err == nil || !strings.Contains(err.Error(), "chat not found") || strings.Contains(err.Error(), token) {
		t.Errorf("error %v", err)
	}
	telegramAPI = "http://127.0.0.1:1"
	if err := SendTelegram(context.Background(), tg, "hi"); err == nil || strings.Contains(err.Error(), "ABCdef") {
		t.Errorf("unreachable: %v", err)
	}
}

func TestTelegramValid(t *testing.T) {
	for c, want := range map[string]bool{"12345": true, "-1001234567890": true, "@ops_channel": true,
		"0123": false, "@ab": false, "ops": false, "": false} {
		if ValidTelegramChat(c) != want {
			t.Errorf("chat %q: want %v", c, want)
		}
	}
	if !ValidTelegramToken("123456:ABCdefGHIjklMNOpqrSTUvwxYZ_0123456") || ValidTelegramToken("abc") {
		t.Error("token check")
	}
}

func TestTelegramDiscover(t *testing.T) {
	const token = "123456:ABCdefGHIjklMNOpqrSTUvwxYZ_0123456"
	webhook := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bot" + token + "/getMe":
			_, _ = w.Write([]byte(`{"ok":true,"result":{"id":123456,"is_bot":true,"first_name":"Alerts","username":"fw_alerts_bot"}}`))
		case "/bot" + token + "/getUpdates":
			if webhook {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"ok":false,"description":"Conflict: can't use getUpdates method while webhook is active"}`))
				return
			}
			_, _ = w.Write([]byte(`{"ok":true,"result":[
				{"update_id":1,"message":{"chat":{"id":42,"type":"private","first_name":"Ann","last_name":"Ek","username":"annek"}}},
				{"update_id":2,"message":{"chat":{"id":42,"type":"private","first_name":"Ann"}}},
				{"update_id":3,"my_chat_member":{"chat":{"id":-1001234,"type":"supergroup","title":"NOC"}}},
				{"update_id":4,"channel_post":{"chat":{"id":-1005678,"type":"channel","title":"Alarms"}}}]}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"ok":false,"description":"Unauthorized"}`))
		}
	}))
	defer srv.Close()
	old := telegramAPI
	telegramAPI = srv.URL
	defer func() { telegramAPI = old }()

	bot, err := TelegramDiscover(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	want := []TelegramChat{{"42", "private", "Ann Ek (@annek)"}, {"-1001234", "supergroup", "NOC"}, {"-1005678", "channel", "Alarms"}}
	if bot.Username != "fw_alerts_bot" || bot.Name != "Alerts" || len(bot.Chats) != 3 {
		t.Fatalf("got %+v", bot)
	}
	for i := range want {
		if bot.Chats[i] != want[i] {
			t.Errorf("chat %d: %+v, want %+v", i, bot.Chats[i], want[i])
		}
	}
	webhook = true
	if _, err := TelegramDiscover(context.Background(), token); err == nil || !strings.Contains(err.Error(), "webhook") {
		t.Errorf("webhook: %v", err)
	}
	if _, err := TelegramDiscover(context.Background(), "654321:ABCdefGHIjklMNOpqrSTUvwxYZ_0123456"); err == nil || !strings.Contains(err.Error(), "Unauthorized") || strings.Contains(err.Error(), "ABCdef") {
		t.Errorf("wrong token: %v", err)
	}
	if _, err := TelegramDiscover(context.Background(), "nope"); err == nil {
		t.Error("a bad token was taken")
	}
}
