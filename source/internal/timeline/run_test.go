package timeline

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cleanroom/lolc2-hunt/internal/output"
)

func TestIsSnowflake(t *testing.T) {
	if !isSnowflake("1526842362242797598") {
		t.Fatal("expected snowflake")
	}
	if isSnowflake("not-a-snowflake") {
		t.Fatal("unexpected")
	}
}

func TestRepoFromContext(t *testing.T) {
	if got := repoFromContext([]string{"noise", "ExampleOrg/ExampleRepo"}); got != "ExampleOrg/ExampleRepo" {
		t.Fatalf("got %q", got)
	}
}

func TestGuildFromContext(t *testing.T) {
	if got := guildFromContext([]string{"x", "1526842362242797598"}); got != "1526842362242797598" {
		t.Fatalf("got %q", got)
	}
}

func TestSortTimelineNewestFirstPreservesRepeatedCommands(t *testing.T) {
	rows := []output.CommandTimeline{
		{
			Content:       "!cmd 7203 whoami",
			ParsedCommand: "!cmd whoami",
			EvidencePath:  "discord:general:100",
			TimestampUTC:  "2026-11-06T03:02:57.975000+00:00",
		},
		{
			Content:       "shell time /t",
			ParsedCommand: "shell time /t",
			EvidencePath:  "discord:l3-old:200",
			TimestampUTC:  "2026-11-15T14:47:55.738000+00:00",
		},
		{
			Content:       "shell time /t",
			ParsedCommand: "shell time /t",
			EvidencePath:  "discord:l3-new:300",
			TimestampUTC:  "2026-11-16T07:30:00.000000+00:00",
		},
	}
	sortTimelineNewestFirst(rows)
	if rows[0].EvidencePath != "discord:l3-new:300" {
		t.Fatalf("expected newest time command first, got %+v", rows[0])
	}
	if rows[1].EvidencePath != "discord:l3-old:200" {
		t.Fatalf("expected second newest second, got %+v", rows[1])
	}
}

func TestParseDiscordMessageBatchPairsShellReply(t *testing.T) {
	ch := discordChan{ID: "1", Type: 0, Name: "l3-test"}
	var botMsg, opMsg discordMsg
	botMsg.Content = "```03:39 PM```"
	botMsg.ID = "100"
	botMsg.Timestamp = "2026-11-16T07:39:24.000000+00:00"
	botMsg.Author.Bot = true
	opMsg.Content = "shell time /t"
	opMsg.ID = "99"
	opMsg.Timestamp = "2026-11-16T07:39:23.854000+00:00"
	rows := parseDiscordMessageBatch(ch, []discordMsg{botMsg, opMsg})
	if len(rows) != 1 {
		t.Fatalf("expected 1 row, got %d", len(rows))
	}
	if rows[0].ParsedCommand != "shell time /t" || rows[0].ShellReply != "03:39 PM" {
		t.Fatalf("unexpected row %+v", rows[0])
	}
	if rows[0].Direction != "inbound_operator" {
		t.Fatalf("expected inbound_operator, got %q", rows[0].Direction)
	}
}

func TestPullDiscordFallbackPageOnBotFlood(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/users/@me/guilds":
			_, _ = w.Write([]byte(`[{"id":"111111111111111111"}]`))
		case "/guilds/111111111111111111/channels":
			_, _ = w.Write([]byte(`[{"id":"222","type":0,"name":"l3-deadbeef"}]`))
		case "/guilds/111111111111111111/threads/active":
			_, _ = w.Write([]byte(`{"threads":[]}`))
		case "/channels/222/messages":
			before := r.URL.Query().Get("before")
			if before == "" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("["))
				for i := 0; i < 100; i++ {
					if i > 0 {
						_, _ = w.Write([]byte(","))
					}
					_, _ = fmt.Fprintf(w, `{"id":"%d","content":"bot output","timestamp":"2026-11-16T07:00:00Z","author":{"bot":true}}`, 1000-i)
				}
				_, _ = w.Write([]byte("]"))
				return
			}
			_, _ = w.Write([]byte(`[{"id":"900","content":"shell time /t","timestamp":"2026-11-16T06:59:00Z","author":{"bot":false}}]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	prev := discordAPIBase
	discordAPIBase = srv.URL
	defer func() { discordAPIBase = prev }()

	rows, err := pullDiscord("tok", "")
	if err != nil {
		t.Fatalf("pullDiscord failed: %v", err)
	}
	if len(rows) != 1 || rows[0].ParsedCommand != "shell time /t" {
		t.Fatalf("expected fallback page command, got %+v", rows)
	}
}

func TestPullGitHubMultiIssueFindsNewestIssueCommands(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == "" {
			t.Fatalf("expected User-Agent on GitHub request")
		}
		switch {
		case r.URL.Path == "/user/repos":
			_, _ = w.Write([]byte(`[{"full_name":"org/c2"}]`))
		case r.URL.Path == "/repos/org/c2":
			_, _ = w.Write([]byte(`{"full_name":"org/c2","default_branch":"main"}`))
		case r.URL.Path == "/repos/org/c2/branches":
			_, _ = w.Write([]byte(`[{"name":"main"}]`))
		case strings.HasPrefix(r.URL.Path, "/repos/org/c2/issues") && !strings.Contains(r.URL.Path, "comments"):
			_, _ = w.Write([]byte(`[{"number":2,"title":"host-2"},{"number":1,"title":"host-1"}]`))
		case r.URL.Path == "/repos/org/c2/issues/2/comments":
			_, _ = w.Write([]byte(`[{"id":20,"body":"status ok","created_at":"2026-11-16T07:05:00Z"}]`))
		case r.URL.Path == "/repos/org/c2/issues/1/comments":
			_, _ = w.Write([]byte(`[{"id":10,"body":"cmd time /t","created_at":"2026-11-16T07:04:00Z"}]`))
		case strings.Contains(r.URL.Path, "/commits"), strings.Contains(r.URL.Path, "/pulls"), strings.Contains(r.URL.Path, "/releases"):
			_, _ = w.Write([]byte(`[]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	prev := githubAPIBase
	githubAPIBase = srv.URL
	defer func() { githubAPIBase = prev }()

	rows, err := pullGitHubFull("tok", "", nil)
	if err != nil {
		t.Fatalf("pullGitHubFull failed: %v", err)
	}
	if len(rows) != 1 || rows[0].ParsedCommand != "cmd time /t" {
		t.Fatalf("expected issue 1 command, got %+v", rows)
	}
}

func TestPullTelegramLatestOffsetAndBotSuffix(t *testing.T) {
	var seenQueries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenQueries = append(seenQueries, r.URL.RawQuery)
		if strings.Contains(r.URL.RawQuery, "offset=-100") {
			_, _ = w.Write([]byte(`{"ok":true,"result":[{"update_id":1,"message":{"message_id":9,"date":1794816000,"text":"/time@testbot /t","chat":{"id":42}}}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":[]}`))
	}))
	defer srv.Close()

	prev := telegramAPIBase
	telegramAPIBase = srv.URL
	defer func() { telegramAPIBase = prev }()

	rows, err := pullTelegram("123:abc")
	if err != nil {
		t.Fatalf("pullTelegram failed: %v", err)
	}
	if len(rows) != 1 || rows[0].ParsedCommand != "/time /t" {
		t.Fatalf("expected normalized /time /t, got %+v", rows)
	}
	if len(seenQueries) == 0 || !strings.Contains(seenQueries[0], "offset=-100") {
		t.Fatalf("expected offset=-100 query first, got %+v", seenQueries)
	}
}
