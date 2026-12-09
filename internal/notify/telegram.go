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

// TelegramChat is a chat a bot has heard from: its id (what a target's
// Chats take), its type (private, group, supergroup, channel) and its name.
type TelegramChat struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Title string `json:"title"`
}

// TelegramBot is what Discover finds out: the bot's @name (without the @)
// and display name, and the chats it heard from in the updates Telegram
// keeps (the last 24 hours, unread by anyone else).
type TelegramBot struct {
	Username string
	Name     string
	Chats    []TelegramChat
}

// TelegramDiscover asks the Bot API who the bot with token is (getMe) and
// which chats wrote to it or added it (getUpdates, read without
// confirming them, so they stay for another reader). The token never
// appears in an error.
func TelegramDiscover(ctx context.Context, token string) (TelegramBot, error) {
	var bot TelegramBot
	if !ValidTelegramToken(token) {
		return bot, errors.New("that is not a bot token (123456789:AA...)")
	}
	var me struct {
		Username  string `json:"username"`
		FirstName string `json:"first_name"`
	}
	if err := telegramCall(ctx, token, "getMe", &me); err != nil {
		return bot, err
	}
	bot.Username, bot.Name = me.Username, me.FirstName
	type chat struct {
		ID        int64  `json:"id"`
		Type      string `json:"type"`
		Title     string `json:"title"`
		Username  string `json:"username"`
		FirstName string `json:"first_name"`
		LastName  string `json:"last_name"`
	}
	type withChat struct {
		Chat *chat `json:"chat"`
	}
	var updates []struct {
		Message           *withChat `json:"message"`
		EditedMessage     *withChat `json:"edited_message"`
		ChannelPost       *withChat `json:"channel_post"`
		EditedChannelPost *withChat `json:"edited_channel_post"`
		MyChatMember      *withChat `json:"my_chat_member"`
	}
	if err := telegramCall(ctx, token, "getUpdates", &updates); err != nil {
		return bot, err
	}
	seen := map[int64]bool{}
	for _, u := range updates {
		for _, w := range []*withChat{u.Message, u.EditedMessage, u.ChannelPost, u.EditedChannelPost, u.MyChatMember} {
			if w == nil || w.Chat == nil || w.Chat.ID == 0 || seen[w.Chat.ID] {
				continue
			}
			c := w.Chat
			seen[c.ID] = true
			title := c.Title
			if title == "" {
				title = strings.TrimSpace(c.FirstName + " " + c.LastName)
			}
			if c.Username != "" {
				title = strings.TrimSpace(title + " (@" + c.Username + ")")
			}
			bot.Chats = append(bot.Chats, TelegramChat{ID: fmt.Sprint(c.ID), Type: c.Type, Title: title})
		}
	}
	return bot, nil
}

// telegramCall calls a Bot API method without parameters and decodes its
// result into out.
func telegramCall(ctx context.Context, token, method string, out any) error {
	u := telegramAPI + "/bot" + url.PathEscape(token) + "/" + method
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return errors.New("bad request")
	}
	resp, err := telegramClient.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("telegram %s: %s", method, strings.ReplaceAll(err.Error(), token, "<token>"))
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var r struct {
		OK          bool            `json:"ok"`
		Description string          `json:"description"`
		Result      json.RawMessage `json:"result"`
	}
	if json.Unmarshal(msg, &r) != nil || !r.OK || resp.StatusCode/100 != 2 {
		if r.Description == "" {
			r.Description = resp.Status
		}
		return fmt.Errorf("telegram %s: the Bot API answered %s", method, strings.ReplaceAll(r.Description, token, "<token>"))
	}
	return json.Unmarshal(r.Result, out)
}
