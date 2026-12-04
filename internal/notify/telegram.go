// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Telegram is a target's Telegram messages: sent by the bot whose token is
// BotToken (from @BotFather) to Chats (chat ids, or @channel names).
type Telegram struct {
	BotToken string
	Chats    []string
}

var (
	telegramToken = regexp.MustCompile(`^[0-9]{1,20}:[A-Za-z0-9_-]{20,100}$`)
	telegramChat  = regexp.MustCompile(`^(-?[1-9][0-9]{0,19}|@[A-Za-z][A-Za-z0-9_]{3,31})$`)
)

// ValidTelegramToken tells whether t looks like a bot token (123456:ABC...).
func ValidTelegramToken(t string) bool { return telegramToken.MatchString(t) }

// ValidTelegramChat tells whether c is a chat id (a number, negative for a
// group) or a public channel's @name.
func ValidTelegramChat(c string) bool { return telegramChat.MatchString(c) }

// telegramAPI is the Bot API's base URL; a variable for tests.
var telegramAPI = "https://api.telegram.org"

// telegramMax is the longest message the Bot API takes, in characters.
const telegramMax = 4096

var telegramClient = &http.Client{
	Timeout: 30 * time.Second,
	// Never follow a redirect: the token is in the URL.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// SendTelegram sends text to each of the target's chats by sendMessage, as
// plain text, cut to the API's limit. The token never appears in an error.
func SendTelegram(ctx context.Context, t Telegram, text string) error {
	if utf8.RuneCountInString(text) > telegramMax {
		r := []rune(text)
		text = string(r[:telegramMax-1]) + "…"
	}
	var errs []error
	for _, chat := range t.Chats {
		if err := sendTelegram(ctx, t.BotToken, chat, text); err != nil {
			errs = append(errs, fmt.Errorf("telegram %s: %s", chat, strings.ReplaceAll(err.Error(), t.BotToken, "<token>")))
		}
	}
	return errors.Join(errs...)
}

func sendTelegram(ctx context.Context, token, chat, text string) error {
	body, err := json.Marshal(map[string]any{"chat_id": chat, "text": text, "disable_web_page_preview": true})
	if err != nil {
		return err
	}
	u := telegramAPI + "/bot" + url.PathEscape(token) + "/sendMessage"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return errors.New("bad request")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := telegramClient.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // without the URL, which holds the token
		}
		return err
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var r struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	if json.Unmarshal(msg, &r) == nil && r.OK && resp.StatusCode/100 == 2 {
		return nil
	}
	if r.Description == "" {
		r.Description = strings.TrimSpace(string(msg))
		if len(r.Description) > 200 {
			r.Description = r.Description[:200]
		}
	}
	return fmt.Errorf("the Bot API answered %s: %s", resp.Status, r.Description)
}
