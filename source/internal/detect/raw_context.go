package detect

import "bytes"

var rawContextRules = []struct {
	Platform string
	CredType string
	Needle   []byte
	MinLen   int
}{
	{Platform: "discord", CredType: "webhook", Needle: []byte("discord.com/api/webhooks"), MinLen: 20},
	{Platform: "discord", CredType: "webhook", Needle: []byte("discord.com/api"), MinLen: 16},
	{Platform: "discord", CredType: "webhook", Needle: []byte("discordapp.com/api"), MinLen: 16},
	{Platform: "discord", CredType: "webhook", Needle: []byte("import discord"), MinLen: 12},
	{Platform: "discord", CredType: "webhook", Needle: []byte("discord.Client"), MinLen: 12},
	{Platform: "discord", CredType: "webhook", Needle: []byte("discord.ext."), MinLen: 12},
	{Platform: "discord", CredType: "webhook", Needle: []byte("api/webhooks/"), MinLen: 12},
	{Platform: "telegram", CredType: "session_ref", Needle: []byte("api.telegram.org"), MinLen: 15},
	{Platform: "telegram", CredType: "session_ref", Needle: []byte("telegram.org"), MinLen: 12},
	{Platform: "telegram", CredType: "session_ref", Needle: []byte("telethon"), MinLen: 8},
	{Platform: "telegram", CredType: "session_ref", Needle: []byte("pyrogram"), MinLen: 8},
	{Platform: "telegram", CredType: "session_ref", Needle: []byte("t.me/"), MinLen: 5},
}

func ScanRawContext(data []byte) []Match {
	var out []Match
	seen := map[string]struct{}{}
	for _, rule := range rawContextRules {
		off := 0
		for {
			i := bytes.Index(data[off:], rule.Needle)
			if i < 0 {
				break
			}
			abs := off + i
			end := abs + len(rule.Needle) + 48
			if end > len(data) {
				end = len(data)
			}
			val := string(data[abs:end])
			if len(val) < rule.MinLen {
				off = abs + 1
				continue
			}
			if cut := firstBreak(val); cut > 0 {
				val = val[:cut]
			}
			key := rule.Platform + rule.CredType + val
			if _, ok := seen[key]; ok {
				off = abs + 1
				continue
			}
			seen[key] = struct{}{}
			out = append(out, Match{
				Platform: rule.Platform,
				CredType: rule.CredType,
				Value:    val,
				Offset:   abs,
			})
			off = abs + len(rule.Needle)
		}
	}
	out = append(out, scanUTF16Needles(data)...)
	return out
}

func scanUTF16Needles(data []byte) []Match {
	needles := []struct {
		Platform string
		Text     string
	}{
		{"discord", "discord"},
		{"discord", "Discord"},
		{"telegram", "telegram"},
		{"telegram", "Telethon"},
	}
	var out []Match
	seen := map[string]struct{}{}
	for _, n := range needles {
		b := utf16LE(n.Text)
		off := 0
		for {
			i := bytes.Index(data[off:], b)
			if i < 0 {
				break
			}
			abs := off + i
			val := n.Text
			key := n.Platform + val
			if _, ok := seen[key]; ok {
				off = abs + 2
				continue
			}
			seen[key] = struct{}{}
			credType := "webhook"
			if n.Platform == "telegram" {
				credType = "session_ref"
			}
			out = append(out, Match{
				Platform: n.Platform,
				CredType: credType,
				Value:    val,
				Offset:   abs,
			})
			off = abs + len(b)
		}
	}
	return out
}

func utf16LE(s string) []byte {
	out := make([]byte, 0, len(s)*2)
	for i := 0; i < len(s); i++ {
		out = append(out, s[i], 0)
	}
	return out
}

func firstBreak(s string) int {
	for i, r := range s {
		if r == 0 || r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return i
		}
	}
	return -1
}
