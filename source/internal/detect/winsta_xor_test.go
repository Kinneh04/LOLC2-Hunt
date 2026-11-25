package detect

import (
	"os"
	"path/filepath"
	"testing"
)

func xorBytes(s string, key byte) []byte {
	out := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		out[i] = s[i] ^ key
	}
	return out
}

func TestScanWinstaSleepMaskTokensFromEncBlob(t *testing.T) {
	enc := []byte{
		0xe8, 0xf1, 0xf0, 0x97, 0xea, 0xe1, 0xe4, 0x96, 0xea, 0xf1, 0xc2, 0x95, 0xeb, 0xf1, 0xec, 0x90,
		0xe8, 0xe1, 0xfc, 0x96, 0xeb, 0xcf, 0xe8, 0xd2, 0xeb, 0xc2, 0x8b, 0xe2, 0xcf, 0xf2, 0xce, 0xfc,
		0xcf, 0x8b, 0xea, 0x97, 0xd2, 0xf5, 0xf5, 0xe3, 0xc0, 0x9d, 0x90, 0xd2, 0xcb, 0xc1, 0x94, 0x9d,
		0xc4, 0xca, 0xed, 0xcc, 0x93, 0x95, 0x9d, 0xcd, 0x96, 0x92, 0xc8, 0xcd, 0xff, 0xc8, 0xe0, 0x9d,
		0xd7, 0xc1, 0xdf, 0xfa, 0xd4, 0xcc, 0xce, 0xfc,
	}
	matches := ScanWinstaSleepMaskTokens(enc)
	if len(matches) != 1 {
		t.Fatalf("expected 1 token from implant enc blob, got %d", len(matches))
	}
	if len(matches[0].Value) != 72 {
		t.Fatalf("token len %d", len(matches[0].Value))
	}
	if !ValidDiscordBotToken(matches[0].Value) {
		t.Fatalf("decoded value failed validator: %q", matches[0].Value)
	}
}

func TestScanSleepMaskXORArbitraryKeysAndPlatforms(t *testing.T) {
	discord := "MTI0ODc2NTQzMjEwOTg3NjU0.GxAbCd.Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
	telegram := "1234567890:AbCdEfGhIjKlMnOpQr1StUvWxYz2AbCdeFgHiJkL"
	gh := "ghp_aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2"

	buf := make([]byte, 512)
	copy(buf[32:], xorBytes(discord, 0x37))
	copy(buf[160:], xorBytes(telegram, 0xA5))
	copy(buf[280:], xorBytes(gh, 0x5B))

	matches := ScanSleepMaskXOR(buf)
	found := map[string]string{}
	for _, m := range matches {
		found[m.Platform+":"+m.CredType] = m.Value
	}
	if found["discord:bot_token"] != discord {
		t.Fatalf("discord mismatch: %q", found["discord:bot_token"])
	}
	if found["telegram:bot_token"] != telegram {
		t.Fatalf("telegram mismatch: %q", found["telegram:bot_token"])
	}
	if found["github:pat"] != gh {
		t.Fatalf("github mismatch: %q", found["github:pat"])
	}
}

func TestScanTelethonSessionXORFromDysorrowFixture(t *testing.T) {
	path := filepath.Join("..", "..", "fixtures", "implants", "dysorrow_session_py_fragment.bin")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Skip(err)
	}
	matches := ScanSessionRefs(data)
	if len(matches) == 0 {
		t.Skip("no string_session in dysorrow fragment")
	}
	sess := matches[0].Value
	const key byte = 0xA5
	enc := make([]byte, len(sess))
	for i := range sess {
		enc[i] = sess[i] ^ key
	}
	pad := append(make([]byte, 128), enc...)
	found := false
	for _, m := range ScanSleepMaskXOR(pad) {
		if m.CredType == "string_session" && m.Value == sess {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected XOR string_session, got %+v", ScanSleepMaskXOR(pad))
	}
}

func TestScanSleepMaskXORSkipsPlaintextAndNoise(t *testing.T) {
	plain := []byte("MTU2ODA3OTg0NTI5MDY3NjMwNg.GjWkYj.O2wPPFe85wnd18aoHi608h37mhZmE8rdz_qikY")
	if m := ScanSleepMaskXOR(plain); len(m) != 0 {
		t.Fatalf("expected 0 XOR matches for plaintext, got %+v", m)
	}
	noise := make([]byte, 4096)
	for i := range noise {
		noise[i] = byte((i * 131) & 0xFF)
	}
	if m := ScanSleepMaskXOR(noise); len(m) != 0 {
		t.Fatalf("expected 0 matches on noise, got %+v", m)
	}
}
