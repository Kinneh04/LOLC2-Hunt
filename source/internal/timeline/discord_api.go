package timeline

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const discordAPI = "https://discord.com/api/v10"

type discordChannel struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type int    `json:"type"`
}

type discordMessage struct {
	ID        string `json:"id"`
	Content   string `json:"content"`
	Timestamp string `json:"timestamp"`
	Author    struct {
		Bot  bool   `json:"bot"`
		ID   string `json:"id"`
		Name string `json:"username"`
	} `json:"author"`
}

// FetchDiscordGuildTimeline pulls read-only channel messages (analyst/server side only).
func FetchDiscordGuildTimeline(botToken, guildID string, maxMessagesPerChannel int) ([]Candidate, error) {
	if maxMessagesPerChannel <= 0 {
		maxMessagesPerChannel = 50
	}
	token := strings.TrimSpace(botToken)
	if token == "" {
		return nil, fmt.Errorf("empty bot token")
	}
	channels, err := discordGET[[]discordChannel](token, "/guilds/"+guildID+"/channels")
	if err != nil {
		return nil, err
	}
	var out []Candidate
	for _, ch := range channels {
		if ch.Type != 0 && ch.Type != 5 && ch.Type != 11 {
			continue
		}
		msgs, err := discordGET[[]discordMessage](token, "/channels/"+ch.ID+"/messages?limit="+itoa(maxMessagesPerChannel))
		if err != nil {
			continue
		}
		for _, msg := range msgs {
			content := strings.TrimSpace(msg.Content)
			if content == "" {
				continue
			}
			dir := "inbound_operator"
			if msg.Author.Bot {
				dir = "outbound_implant"
			}
			out = append(out, Candidate{
				Platform:      "discord",
				Source:        "discord_api",
				RawContent:    content,
				ParsedCommand: ParseCommand("discord", content),
				Channel:       ch.Name,
				TimestampUTC:  msg.Timestamp,
				Direction:     dir,
				EvidencePath:  "guild:" + guildID + "/channel:" + ch.ID,
			})
		}
		time.Sleep(300 * time.Millisecond)
	}
	return out, nil
}

func discordGET[T any](token, path string) (T, error) {
	var zero T
	req, err := http.NewRequest(http.MethodGet, discordAPI+path, nil)
	if err != nil {
		return zero, err
	}
	req.Header.Set("Authorization", "Bot "+token)
	req.Header.Set("User-Agent", "LOLC2-Hunt-Timeline/1.0 (authorized forensics)")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return zero, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return zero, fmt.Errorf("discord api %s: %s", resp.Status, string(body))
	}
	var out T
	if err := json.Unmarshal(body, &out); err != nil {
		return zero, err
	}
	return out, nil
}

func itoa(n int) string {
	if n <= 0 {
		return "50"
	}
	s := fmt.Sprintf("%d", n)
	return s
}
