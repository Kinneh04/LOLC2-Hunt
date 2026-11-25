package detect

import "testing"

// Shapes used by ../testcases (fake secrets for harness EXEs).
const (
	tcDiscordBot      = "MTIxMDk5NTg3NjU0MzIxMDk5.GaBcDe.FgHiJkLmNoPqRsTuVwXyZ1234567890AbCdEfGh"
	tcTelegramBot     = "1234567890:AbCdEfGhIjKlMnOpQr1StUvWxYz2AbCde"
	tcGitHubPAT       = "github_pat_11ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz01234567890123456789012345678901234567890123456"
	tcTelethonSession = "1BJWap1wBu0PjGRfEis55VGaYAmO77eVu0WgdkoRSXo5DixM6BsVeoKTm48GgoLI0iG8O4wudU0nPx1zIfoCWiGZCPUcSXqVHWvipcxDzSKaDpJKQa-1o2bMb_8XZ8sX4OxSBiNOkfd82VvGwbqbEkwWPnzQubqaEQjq-gbFiuhNVtYVa3opSc6sN5h_auRZ5mdEjP1YT1e_TBJlE0CNDpKggJ5Fjr1oaDLktmxYOHyMrnjJWeVE5QMRJoXW0NArbTD5nlXOhljjWIyVocPkACjjDF0yjVYL1ukeu0BughEKfnkuJJzuea-tZHUFuZ71vZIszGt6O_8Q_Q40BEvcQPnEuEKifj-w="
)

func TestTestcasesFakeCredentialShapes(t *testing.T) {
	if !ValidDiscordBotToken(tcDiscordBot) {
		t.Fatal("discord testcase token rejected")
	}
	if !TelegramBotTokenPlausible(tcTelegramBot) {
		t.Fatal("telegram bot testcase token rejected")
	}
	if !githubPATPlausible(tcGitHubPAT) {
		t.Fatal("github testcase pat rejected")
	}
	if !ValidTelethonStringSession(tcTelethonSession) {
		t.Fatal("telethon testcase session rejected")
	}
}