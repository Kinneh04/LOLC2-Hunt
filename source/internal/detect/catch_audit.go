package detect

import (
	"fmt"
	"strings"

	"cleanroom/lolc2-hunt/internal/testutil/implant"
)

// CatchRow is one emulated credential family under test.
type CatchRow struct {
	ID         string
	Family     string
	Platform   string
	CredType   string
	Scanner    string
	Source     string
	Optional   bool
	Caught     bool
	RecoverOK  bool
	SkipReason string
}

func scanFixture(data []byte, scanner string) []Match {
	switch scanner {
	case "ScanSleepMaskXOR":
		return ScanSleepMaskXOR(data)
	case "ScanSessionRefs":
		return ScanSessionRefs(data)
	case "ScanAll":
		return ScanAll(data, nil)
	default:
		if strings.Contains(scanner, "ScanSleepMaskXOR") {
			return ScanSleepMaskXOR(data)
		}
		return ScanAll(data, nil)
	}
}

func matchExpected(matches []Match, platform, credType string) (Match, bool) {
	for _, m := range matches {
		if m.Platform == platform && m.CredType == credType {
			return m, true
		}
	}
	return Match{}, false
}

func recoverOK(m Match) bool {
	switch {
	case m.Platform == "discord" && m.CredType == "bot_token":
		return ValidDiscordBotToken(m.Value)
	case m.Platform == "telegram" && m.CredType == "bot_token":
		return TelegramBotTokenPlausible(m.Value)
	case m.Platform == "github" && m.CredType == "pat":
		return githubPATPlausible(m.Value)
	case m.Platform == "telegram" && m.CredType == "string_session":
		return ValidTelethonStringSession(m.Value)
	default:
		return true
	}
}

// RunCatchAudit exercises manifest fixtures plus inline repo-shaped emulations.
func RunCatchAudit() ([]CatchRow, error) {
	rows, dir, err := implant.LoadManifest()
	if err != nil {
		return nil, err
	}
	var out []CatchRow
	for _, e := range rows {
		row := CatchRow{
			ID:       e.ID,
			Family:   e.Family,
			Platform: e.ExpectPlatform,
			CredType: e.ExpectCredType,
			Scanner:  e.Scanner,
			Source:   e.Source,
			Optional: e.OptionalLiveBinary,
		}
		data, err := implant.ReadFixture(dir, e)
		if err != nil {
			row.SkipReason = err.Error()
			out = append(out, row)
			continue
		}
		matches := scanFixture(data, e.Scanner)
		if hit, ok := matchExpected(matches, e.ExpectPlatform, e.ExpectCredType); ok {
			row.Caught = true
			row.RecoverOK = recoverOK(hit)
		} else if row.Optional {
			row.SkipReason = "optional binary (rebuild implant or use enc blob fixture)"
		}
		out = append(out, row)
	}
	out = append(out, runInlineEmulations()...)
	return out, nil
}

func runInlineEmulations() []CatchRow {
	type spec struct {
		id, family, platform, credType, scanner string
		build                                   func() []byte
	}
	specs := []spec{
		{
			id: "emulated_discord_webhook", family: "synthetic_credentials", platform: "discord", credType: "webhook", scanner: "ScanAll",
			build: func() []byte {
				return []byte("https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz0123456789012345678901234567890123456789012345678901234")
			},
		},
		{
			id: "emulated_github_classic_ghp", family: "synthetic_credentials", platform: "github", credType: "pat", scanner: "ScanAll",
			build: func() []byte { return []byte("export GITHUB_TOKEN=ghp_123456789012345678901234567890123456\n") },
		},
		{
			id: "emulated_dysorrow_api_pair", family: "Dysorrow", platform: "telegram", credType: "api_id", scanner: "ScanAll",
			build: func() []byte {
				return []byte("API_ID = 30361524\nAPI_HASH = \"f6afe72025ecd424704902153f32de5a\"\n")
			},
		},
		{
			id: "emulated_cerberos_python", family: "Cerberos-C2", platform: "discord", credType: "bot_token", scanner: "ScanAll",
			build: func() []byte {
				return []byte(`BOT_TOKEN = "MTIxMDk5NTg3NjU0MzIxMDk5.GaBcDe.FgHiJkLmNoPqRsTuVwXyZ0123456789AbCd"` + "\nbot.run(BOT_TOKEN)")
			},
		},
		{
			id: "emulated_github_pat_xor", family: "gitcy", platform: "github", credType: "pat", scanner: "ScanSleepMaskXOR",
			build: func() []byte {
				plain := "ghp_aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2"
				out := make([]byte, len(plain))
				for i := 0; i < len(plain); i++ {
					out[i] = plain[i] ^ 0x5B
				}
				return embedNoise(out, 128)
			},
		},
	}
	var out []CatchRow
	for _, s := range specs {
		data := s.build()
		matches := scanFixture(data, s.scanner)
		row := CatchRow{
			ID: s.id, Family: s.family, Platform: s.platform, CredType: s.credType,
			Scanner: s.scanner, Source: "inline emulation",
		}
		if hit, ok := matchExpected(matches, s.platform, s.credType); ok {
			row.Caught = true
			row.RecoverOK = recoverOK(hit)
		}
		out = append(out, row)
	}
	// api_hash row for dysorrow (paired)
	hashRow := CatchRow{
		ID: "emulated_dysorrow_api_hash", Family: "Dysorrow", Platform: "telegram", CredType: "api_hash",
		Scanner: "ScanAll", Source: "inline emulation (paired with api_id)",
	}
	data := []byte("API_ID = 30361524\nAPI_HASH = \"f6afe72025ecd424704902153f32de5a\"\n")
	if _, ok := matchExpected(ScanAll(data, nil), "telegram", "api_hash"); ok {
		hashRow.Caught = true
		hashRow.RecoverOK = true
	}
	out = append(out, hashRow)
	return out
}

func embedNoise(inner []byte, offset int) []byte {
	buf := make([]byte, offset+len(inner)+256)
	for i := range buf {
		buf[i] = byte((i * 97) & 0xFF)
	}
	copy(buf[offset:], inner)
	return buf
}

// FormatCatchReport renders a human-readable matrix.
func FormatCatchReport(rows []CatchRow) string {
	var b strings.Builder
	b.WriteString("IMPLANT CATCH AUDIT (emulated lab credentials)\n")
	b.WriteString(fmt.Sprintf("%-36s %-22s %-10s %-16s %s\n", "ID", "FAMILY", "PLATFORM", "CRED_TYPE", "RESULT"))
	for _, r := range rows {
		res := "MISS"
		if r.Caught {
			if r.CredType == "api_id" || r.CredType == "api_hash" || r.CredType == "string_session" || r.CredType == "webhook" {
				res = "CAUGHT (detect)"
			} else if r.RecoverOK {
				res = "CAUGHT + shape OK"
			} else {
				res = "CAUGHT (shape fail)"
			}
		} else if r.SkipReason != "" {
			res = "SKIP: " + r.SkipReason
		}
		b.WriteString(fmt.Sprintf("%-36s %-22s %-10s %-16s %s\n", r.ID, r.Family, r.Platform, r.CredType, res))
	}
	return b.String()
}

func CatchAuditAllMandatoryPassed(rows []CatchRow) (bool, int, int) {
	var miss, mandatory int
	for _, r := range rows {
		if r.Optional && !r.Caught {
			continue
		}
		if r.SkipReason != "" && !r.Optional {
			miss++
			mandatory++
			continue
		}
		if !r.Optional {
			mandatory++
			if !r.Caught {
				miss++
			}
		}
	}
	return miss == 0, mandatory, miss
}