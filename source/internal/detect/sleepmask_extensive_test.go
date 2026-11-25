package detect

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"testing"
)

// makeValidTelethonSession builds a structurally valid v1 Telethon StringSession
// (DC 1..5, IPv4=263 bytes or IPv6=275 bytes, 256-byte high-entropy auth key).
func makeValidTelethonSession(dc byte, ipv6 bool, seed byte) string {
	n := 263
	if ipv6 {
		n = 275
	}
	raw := make([]byte, n)
	raw[0] = dc
	if !ipv6 {
		// IPv4 (4 bytes) + port (2 bytes)
		raw[1], raw[2], raw[3], raw[4] = 149, 154, 167, 51
		binary.BigEndian.PutUint16(raw[5:7], 443)
	} else {
		// IPv6 (16 bytes) + port (2 bytes)
		raw[1] = 0x20
		raw[2] = 0x01
		binary.BigEndian.PutUint16(raw[17:19], 443)
	}
	authStart := n - 256
	for i := 0; i < 256; i++ {
		raw[authStart+i] = byte((i*37 + int(seed)*13 + 7) & 0xFF)
	}
	return "1" + base64.URLEncoding.EncodeToString(raw)
}

func makeNoise(n int, seed uint32) []byte {
	out := make([]byte, n)
	x := seed
	if x == 0 {
		x = 0x12345678
	}
	for i := range out {
		// xorshift32
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		out[i] = byte(x)
	}
	return out
}

func TestSleepMaskXORAll255KeysAllPlatforms(t *testing.T) {
	discordTok := "MTI0ODc2NTQzMjEwOTg3NjU0.GxAbCd.Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
	telegramTok := "1234567890:AbCdEfGhIjKlMnOpQr1StUvWxYz2AbCdeFgHiJkL"
	ghClassic := []string{
		"ghp_aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2",
		"gho_zY9xW8vU7tS6rQ5pO4nM3lK2jI1hG0fE9dC8",
		"ghu_mN1bV2cX3zL4kJ5hG6fD7sA8pO9iU0yT1rE2",
		"ghs_qW1eR2tY3uI4oP5aS6dF7gH8jK9lZ0xC1vB2",
		"ghr_pL9oK8iJ7uH6yG5tF4rD3eS2wA1qZ0xC9vB8",
	}
	ghFine := "github_pat_11AA22BB33CC44DD55EE66_aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2yZ3aB4cD5eF6gH7iJ8kL"
	tgSessV4 := makeValidTelethonSession(2, false, 1)
	tgSessV6 := makeValidTelethonSession(4, true, 9)

	// Sanity check all fixtures pass their direct validators.
	if !ValidDiscordBotToken(discordTok) {
		t.Fatal("discord fixture failed validator")
	}
	if !TelegramBotTokenPlausible(telegramTok) {
		t.Fatal("telegram fixture failed validator")
	}
	for _, pat := range ghClassic {
		if !githubPATPlausible(pat) {
			t.Fatalf("github classic fixture %q failed validator", pat)
		}
	}
	if !githubPATPlausible(ghFine) {
		t.Fatal("github fine-grained fixture failed validator")
	}
	if !ValidTelethonStringSession(tgSessV4) || !ValidTelethonStringSession(tgSessV6) {
		t.Fatal("telethon session fixtures failed validator")
	}

	type testCase struct {
		name     string
		platform string
		credType string
		secret   string
	}
	cases := []testCase{
		{"discord_bot", "discord", "bot_token", discordTok},
		{"telegram_bot", "telegram", "bot_token", telegramTok},
		{"github_fine_pat", "github", "pat", ghFine},
		{"telethon_ipv4", "telegram", "string_session", tgSessV4},
		{"telethon_ipv6", "telegram", "string_session", tgSessV6},
	}
	for i, pat := range ghClassic {
		cases = append(cases, testCase{
			name:     fmt.Sprintf("github_classic_%d", i),
			platform: "github",
			credType: "pat",
			secret:   pat,
		})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for key := 1; key <= 255; key++ {
				k := byte(key)
				// Surround with a non-token delimiter byte (space ^ k) so trailing/leading chars equal to k
				// aren't mathematically ambiguous with zero-padding, while still testing every key 0x01..0xFF.
				pad := byte(' ') ^ k
				buf := make([]byte, 32+len(tc.secret)+32)
				for i := range buf {
					buf[i] = pad
				}
				copy(buf[32:], xorBytes(tc.secret, k))

				matches := ScanSleepMaskXOR(buf)
				found := false
				for _, m := range matches {
					if m.Platform == tc.platform && m.CredType == tc.credType && m.Value == tc.secret {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("key=0x%02x: failed to recover %s:%s (got %d matches: %+v)", k, tc.platform, tc.credType, len(matches), matches)
				}
			}
		})
	}
}

func TestSleepMaskXORMultiCredentialDifferentKeysInNoisyBuffer(t *testing.T) {
	discordTok := "MTI0ODc2NTQzMjEwOTg3NjU0.GxAbCd.Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
	telegramTok := "1234567890:AbCdEfGhIjKlMnOpQr1StUvWxYz2AbCdeFgHiJkL"
	ghClassic := "ghp_aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2"
	ghFine := "github_pat_11AA22BB33CC44DD55EE66_aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2yZ3aB4cD5eF6gH7iJ8kL"
	tgSess := makeValidTelethonSession(3, false, 42)

	buf := makeNoise(4096, 0xCAFEBABE)
	// Place zero-terminated XOR blobs (realistic C/Go static buffers) at varied offsets with distinct keys.
	place := func(off int, s string, k byte) {
		buf[off-1] = 0
		copy(buf[off:], xorBytes(s, k))
		buf[off+len(s)] = 0
		buf[off+len(s)+1] = 0
	}
	place(64, discordTok, 0x19)
	place(400, telegramTok, 0x7E)
	place(800, ghClassic, 0xC3)
	place(1200, ghFine, 0x41) // 'A' — valid b64url byte, tests null boundary handling!
	place(2000, tgSess, 0xFE)

	matches := ScanSleepMaskXOR(buf)
	got := map[string]bool{}
	for _, m := range matches {
		got[m.Platform+"|"+m.CredType+"|"+m.Value] = true
	}

	wants := []string{
		"discord|bot_token|" + discordTok,
		"telegram|bot_token|" + telegramTok,
		"github|pat|" + ghClassic,
		"github|pat|" + ghFine,
		"telegram|string_session|" + tgSess,
	}
	for _, w := range wants {
		if !got[w] {
			t.Errorf("missing expected match %q; got %+v", w, matches)
		}
	}
}

func TestSleepMaskXORDeduplicatesAcrossKeysAndOffsets(t *testing.T) {
	discordTok := "MTI0ODc2NTQzMjEwOTg3NjU0.GxAbCd.Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
	buf := make([]byte, 512)
	copy(buf[16:], xorBytes(discordTok, 0x22))
	copy(buf[200:], xorBytes(discordTok, 0x99))
	copy(buf[350:], xorBytes(discordTok, 0x22))

	matches := ScanSleepMaskXOR(buf)
	count := 0
	for _, m := range matches {
		if m.Platform == "discord" && m.CredType == "bot_token" && m.Value == discordTok {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected deduplicated count=1, got %d (%+v)", count, matches)
	}
}

func TestSleepMaskXORBoundaryPositionsAndTruncations(t *testing.T) {
	discordTok := "MTI0ODc2NTQzMjEwOTg3NjU0.GxAbCd.Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
	ghClassic := "ghp_aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2"

	// Exact buffer size (offset 0 to len(buf))
	t.Run("exact_fit_discord", func(t *testing.T) {
		enc := xorBytes(discordTok, 0x55)
		matches := ScanSleepMaskXOR(enc)
		if len(matches) != 1 || matches[0].Value != discordTok || matches[0].Offset != 0 {
			t.Fatalf("exact fit discord failed: %+v", matches)
		}
	})

	t.Run("exact_fit_github", func(t *testing.T) {
		enc := xorBytes(ghClassic, 0xAA)
		matches := ScanSleepMaskXOR(enc)
		if len(matches) != 1 || matches[0].Value != ghClassic || matches[0].Offset != 0 {
			t.Fatalf("exact fit github failed: %+v", matches)
		}
	})

	// Buffer shorter than minimum 40 bytes must not panic or match
	t.Run("short_buffers", func(t *testing.T) {
		for n := 0; n < 40; n++ {
			if m := ScanSleepMaskXOR(make([]byte, n)); len(m) != 0 {
				t.Fatalf("len=%d returned unexpected matches: %+v", n, m)
			}
		}
	})

	// Truncated tokens must not match
	t.Run("truncated_tokens", func(t *testing.T) {
		truncDiscord := discordTok[:45] // too short final HMAC segment
		truncGH := ghClassic[:35]       // fewer than 36 suffix chars
		buf := make([]byte, 256)
		copy(buf[10:], xorBytes(truncDiscord, 0x33))
		copy(buf[120:], xorBytes(truncGH, 0x44))
		if m := ScanSleepMaskXOR(buf); len(m) != 0 {
			t.Fatalf("expected 0 matches for truncated tokens, got %+v", m)
		}
	})
}

func TestSleepMaskXORNegativeFalsePositiveResistance(t *testing.T) {
	// 1. Plaintext (key=0) must never be reported by ScanSleepMaskXOR
	plainBuf := []byte(
		"MTI0ODc2NTQzMjEwOTg3NjU0.GxAbCd.Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2\x00" +
			"1234567890:AbCdEfGhIjKlMnOpQr1StUvWxYz2AbCdeFgHiJkL\x00" +
			"ghp_aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2\x00" +
			makeValidTelethonSession(2, false, 7),
	)
	if m := ScanSleepMaskXOR(plainBuf); len(m) != 0 {
		t.Fatalf("expected 0 XOR matches on plaintext buffer, got %+v", m)
	}

	// 2. Invalid credentials XOR-encoded must be rejected by validators
	invalids := []string{
		"ghx_aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2",              // invalid GitHub prefix
		"ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",              // low diversity
		"1234567890:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",        // low diversity telegram
		makeValidTelethonSession(0, false, 1),                   // invalid DC 0
		makeValidTelethonSession(6, false, 1),                   // invalid DC 6
		"AAAAAAAAAAAAAAAAAAAAAAAA.BBBBBB.CCCCCCCCCCCCCCCCCCCCCC", // non-snowflake Discord
	}
	for i, inv := range invalids {
		buf := make([]byte, 32+len(inv)+32)
		copy(buf[32:], xorBytes(inv, byte(0x21+i)))
		if m := ScanSleepMaskXOR(buf); len(m) != 0 {
			t.Errorf("invalid case %d (%q) falsely matched: %+v", i, inv, m)
		}
	}

	// 3. 64 KiB pseudo-random noise must yield 0 false positives
	noise := makeNoise(64*1024, 0xDEADBEEF)
	if m := ScanSleepMaskXOR(noise); len(m) != 0 {
		t.Fatalf("expected 0 false positives on 64KiB noise, got %d: %+v", len(m), m)
	}
}
