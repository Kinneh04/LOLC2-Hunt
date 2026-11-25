package timeline

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cleanroom/lolc2-hunt/internal/hunt"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func httpResp(status int, ct string, body []byte) *http.Response {
	h := make(http.Header)
	if ct != "" {
		h.Set("Content-Type", ct)
	}
	return &http.Response{
		StatusCode: status,
		Header:     h,
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
}

func readDirEntries(t *testing.T, rootDir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	err := filepath.Walk(rootDir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		rel, err := filepath.Rel(rootDir, p)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out[filepath.ToSlash(rel)] = b
		return nil
	})
	if err != nil {
		t.Fatalf("walk dir %s: %v", rootDir, err)
	}
	return out
}

func makeFakeGitHubZipball(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range files {
		w, err := zw.Create("org-c2-abc123/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestDiscordPullCollectsPairedAndStandaloneAttachments(t *testing.T) {
	pngBytes := []byte("\x89PNG\r\n\x1a\nfake-discord-screenshot")
	exfilBytes := []byte("PK\x03\x04fake-exfil-zip")

	prevClient := pullHTTPClient
	pullHTTPClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/users/@me/guilds"):
				return httpResp(200, "application/json", []byte(`[{"id":"111111111111111111"}]`)), nil
			case strings.HasSuffix(r.URL.Path, "/guilds/111111111111111111/channels"):
				return httpResp(200, "application/json", []byte(`[{"id":"222","type":0,"name":"l3-agent"}]`)), nil
			case strings.HasSuffix(r.URL.Path, "/guilds/111111111111111111/threads/active"):
				return httpResp(200, "application/json", []byte(`{"threads":[]}`)), nil
			case strings.HasSuffix(r.URL.Path, "/channels/222/messages"):
				// Newest-first: msg 102 (bot reply with screenshot), msg 101 (operator !screenshot), msg 100 (standalone bot exfil)
				return httpResp(200, "application/json", []byte(`[
					{"id":"102","content":"done","timestamp":"2026-11-25T10:00:05Z","author":{"bot":true},
					 "attachments":[{"id":"a1","filename":"screen.png","size":30,"content_type":"image/png","url":"https://cdn.discordapp.com/attachments/222/a1/screen.png"}]},
					{"id":"101","content":"!screenshot","timestamp":"2026-11-25T10:00:00Z","author":{"bot":false}},
					{"id":"100","content":"","timestamp":"2026-11-25T09:59:00Z","author":{"bot":true},
					 "attachments":[{"id":"a0","filename":"loot.zip","size":18,"content_type":"application/zip","url":"https://cdn.discordapp.com/attachments/222/a0/loot.zip"}]}
				]`)), nil
			case strings.HasSuffix(r.URL.Path, "/screen.png"):
				return httpResp(200, "image/png", pngBytes), nil
			case strings.HasSuffix(r.URL.Path, "/loot.zip"):
				return httpResp(200, "application/zip", exfilBytes), nil
			default:
				return httpResp(404, "", nil), nil
			}
		}),
	}
	defer func() { pullHTTPClient = prevClient }()

	bundle := NewBundleWriter("test-discord-att")
	rows, err := pullDiscordWithBundle("tok", "", bundle)
	if err != nil {
		t.Fatalf("pullDiscordWithBundle: %v", err)
	}
	dirPath, err := bundle.Close()
	if err != nil || dirPath == "" {
		t.Fatalf("bundle close failed: path=%q err=%v", dirPath, err)
	}
	defer os.RemoveAll(dirPath)

	if len(rows) != 2 {
		t.Fatalf("expected 2 rows (1 paired command + 1 standalone exfil), got %d: %+v", len(rows), rows)
	}
	if rows[0].ParsedCommand != "!screenshot" || len(rows[0].Attachments) != 1 {
		t.Fatalf("expected paired !screenshot with 1 attachment, got %+v", rows[0])
	}
	if rows[0].Attachments[0].SHA256 != sha256BytesHex(pngBytes) {
		t.Fatalf("screenshot sha256 mismatch: %+v", rows[0].Attachments[0])
	}
	if rows[1].Direction != "outbound_implant" || len(rows[1].Attachments) != 1 || rows[1].Attachments[0].Filename != "loot.zip" {
		t.Fatalf("expected standalone outbound_implant loot.zip row, got %+v", rows[1])
	}

	entries := readDirEntries(t, dirPath)
	if !bytes.Equal(entries["discord/111111111111111111/l3-agent/102_screen.png"], pngBytes) {
		t.Fatalf("missing or mismatched screen.png in bundle; keys=%v", mapKeys(entries))
	}
	if !bytes.Equal(entries["discord/111111111111111111/l3-agent/100_loot.zip"], exfilBytes) {
		t.Fatalf("missing or mismatched loot.zip in bundle; keys=%v", mapKeys(entries))
	}
	if len(entries["discord/111111111111111111/l3-agent/messages.json"]) == 0 || len(entries["manifest.json"]) == 0 {
		t.Fatalf("missing messages.json or manifest.json in bundle")
	}
}

func TestGitHubPullCollectsRepoPNGCommentImagesAndReleaseAssets(t *testing.T) {
	repoPNG := []byte("\x89PNG\r\n\x1a\nrepo-saved-screenshot")
	commentPNG := []byte("\x89PNG\r\n\x1a\ncomment-embedded-shot")
	releaseZip := []byte("PK\x03\x04release-exfil")
	zipball := makeFakeGitHubZipball(t, map[string][]byte{
		"screenshots/desk.png": repoPNG,
		"README.md":            []byte("# c2"),
	})

	prevClient := pullHTTPClient
	pullHTTPClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.URL.Path == "/user/repos":
				return httpResp(200, "application/json", []byte(`[{"full_name":"org/c2"}]`)), nil
			case r.URL.Path == "/repos/org/c2":
				return httpResp(200, "application/json", []byte(`{"full_name":"org/c2","default_branch":"main"}`)), nil
			case r.URL.Path == "/repos/org/c2/branches":
				return httpResp(200, "application/json", []byte(`[{"name":"main"}]`)), nil
			case r.URL.Path == "/repos/org/c2/zipball/main":
				return httpResp(200, "application/zip", zipball), nil
			case r.URL.Path == "/repos/org/c2/releases":
				return httpResp(200, "application/json", []byte(`[{"assets":[{"id":501,"name":"exfil.zip","content_type":"application/zip","size":17,"browser_download_url":"https://objects.githubusercontent.com/501/exfil.zip"}]}]`)), nil
			case r.URL.Path == "/repos/org/c2/issues":
				return httpResp(200, "application/json", []byte(`[{"number":1,"title":"host"}]`)), nil
			case r.URL.Path == "/repos/org/c2/issues/1/comments":
				return httpResp(200, "application/json", []byte(`[
					{"id":10,"body":"cmd screenshot","created_at":"2026-11-25T10:00:00Z"},
					{"id":11,"body":"done screenshot\n![shot](https://user-images.githubusercontent.com/1/shot.png)","created_at":"2026-11-25T10:00:05Z"}
				]`)), nil
			case strings.Contains(r.URL.Path, "/commits"), strings.Contains(r.URL.Path, "/pulls"):
				return httpResp(200, "application/json", []byte(`[]`)), nil
			case r.URL.Host == "user-images.githubusercontent.com":
				return httpResp(200, "image/png", commentPNG), nil
			case r.URL.Host == "objects.githubusercontent.com":
				return httpResp(200, "application/zip", releaseZip), nil
			default:
				return httpResp(404, "", nil), nil
			}
		}),
	}
	defer func() { pullHTTPClient = prevClient }()

	bundle := NewBundleWriter("test-gh-att")
	rows, err := pullGitHubFull("tok", "", bundle)
	if err != nil {
		t.Fatalf("pullGitHubFull: %v", err)
	}
	dirPath, err := bundle.Close()
	if err != nil || dirPath == "" {
		t.Fatalf("bundle close failed: path=%q err=%v", dirPath, err)
	}
	defer os.RemoveAll(dirPath)

	if len(rows) != 1 || len(rows[0].Attachments) != 1 {
		t.Fatalf("expected 1 row with 1 comment image attachment, got %+v", rows)
	}
	if rows[0].Attachments[0].SHA256 != sha256BytesHex(commentPNG) {
		t.Fatalf("comment image sha256 mismatch: %+v", rows[0].Attachments[0])
	}

	entries := readDirEntries(t, dirPath)
	if !bytes.Equal(entries["github/org__c2/tree/main/screenshots/desk.png"], repoPNG) {
		t.Fatalf("missing per-repo desk.png in bundle; keys=%v", mapKeys(entries))
	}
	if _, dupZip := entries["github/org__c2/zipballs/main.zip"]; dupZip {
		t.Fatal("redundant zipballs/main.zip should not be stored when tree is extracted")
	}
	if !bytes.Equal(entries["github/org__c2/issues/1/attachments/11_shot.png"], commentPNG) {
		t.Fatalf("missing comment shot.png in bundle; keys=%v", mapKeys(entries))
	}
	if !bytes.Equal(entries["github/org__c2/releases/501_exfil.zip"], releaseZip) {
		t.Fatalf("missing release asset exfil.zip in bundle; keys=%v", mapKeys(entries))
	}
}

func TestTelegramBotPullCollectsDocumentsAndPhotosWithoutLeakingToken(t *testing.T) {
	docBytes := []byte("secret-exfil-document")
	photoBytes := []byte("\xff\xd8\xff\xe0fake-jpeg")

	prevClient := pullHTTPClient
	pullHTTPClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/getUpdates"):
				return httpResp(200, "application/json", []byte(`{"ok":true,"result":[
					{"update_id":1,"message":{"message_id":20,"date":1794816000,"caption":"/download C:\\secrets.txt","chat":{"id":42},
					 "document":{"file_id":"DOC1","file_name":"secrets.txt","mime_type":"text/plain","file_size":21}}},
					{"update_id":2,"message":{"message_id":21,"date":1794816010,"chat":{"id":42},
					 "photo":[{"file_id":"PH_SMALL","file_size":5,"width":100,"height":100},{"file_id":"PH_BIG","file_size":13,"width":800,"height":600}]}}
				]}`)), nil
			case strings.HasSuffix(r.URL.Path, "/getFile"):
				fid := r.URL.Query().Get("file_id")
				if fid == "DOC1" {
					return httpResp(200, "application/json", []byte(`{"ok":true,"result":{"file_path":"documents/file_1.txt","file_size":21}}`)), nil
				}
				return httpResp(200, "application/json", []byte(`{"ok":true,"result":{"file_path":"photos/file_2.jpg","file_size":13}}`)), nil
			case strings.HasSuffix(r.URL.Path, "/documents/file_1.txt"):
				return httpResp(200, "text/plain", docBytes), nil
			case strings.HasSuffix(r.URL.Path, "/photos/file_2.jpg"):
				return httpResp(200, "image/jpeg", photoBytes), nil
			default:
				return httpResp(404, "", nil), nil
			}
		}),
	}
	defer func() { pullHTTPClient = prevClient }()

	bundle := NewBundleWriter("test-tg-att")
	rows, err := pullTelegramWithBundle("123456:SECRET_BOT_TOKEN", bundle)
	if err != nil {
		t.Fatalf("pullTelegramWithBundle: %v", err)
	}
	dirPath, err := bundle.Close()
	if err != nil || dirPath == "" {
		t.Fatalf("bundle close failed: path=%q err=%v", dirPath, err)
	}
	defer os.RemoveAll(dirPath)

	if len(rows) != 2 {
		t.Fatalf("expected 2 rows (doc + photo), got %d: %+v", len(rows), rows)
	}
	for _, r := range rows {
		for _, a := range r.Attachments {
			if strings.Contains(a.SourceURL, "SECRET_BOT_TOKEN") {
				t.Fatalf("bot token leaked into attachment SourceURL: %+v", a)
			}
		}
	}
	entries := readDirEntries(t, dirPath)
	if !bytes.Equal(entries["telegram/bot/attachments/chat_42_msg_20_secrets.txt"], docBytes) {
		t.Fatalf("missing telegram document in bundle; keys=%v", mapKeys(entries))
	}
	if !bytes.Equal(entries["telegram/bot/attachments/chat_42_msg_21_file_2.jpg"], photoBytes) {
		t.Fatalf("missing telegram photo in bundle; keys=%v", mapKeys(entries))
	}
}

func TestSanitizeFilename(t *testing.T) {
	if got := sanitizeFilename(`../../evil\path/shot (1).png`); got != "shot__1_.png" {
		t.Fatalf("unexpected sanitized filename: %q", got)
	}
	if got := sanitizeFilename(".."); got != "file.bin" {
		t.Fatalf("expected fallback file.bin, got %q", got)
	}
}

func TestPullFromRecoveredSetsBundlePath(t *testing.T) {
	pngBytes := []byte("\x89PNG\r\n\x1a\nbundle-path-regression")
	prevClient := pullHTTPClient
	prevAuth := discordBotAuthorized
	discordBotAuthorized = func(string) bool { return true }
	pullHTTPClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/users/@me/guilds"):
				return httpResp(200, "application/json", []byte(`[{"id":"111111111111111111"}]`)), nil
			case strings.HasSuffix(r.URL.Path, "/guilds/111111111111111111/channels"):
				return httpResp(200, "application/json", []byte(`[{"id":"222","type":0,"name":"l3-agent"}]`)), nil
			case strings.HasSuffix(r.URL.Path, "/guilds/111111111111111111/threads/active"):
				return httpResp(200, "application/json", []byte(`{"threads":[]}`)), nil
			case strings.HasSuffix(r.URL.Path, "/channels/222/messages"):
				return httpResp(200, "application/json", []byte(`[
					{"id":"102","content":"done","timestamp":"2026-11-25T10:00:05Z","author":{"bot":true},
					 "attachments":[{"id":"a1","filename":"screen.png","size":30,"content_type":"image/png","url":"https://cdn.discordapp.com/attachments/222/a1/screen.png"}]},
					{"id":"101","content":"!screenshot","timestamp":"2026-11-25T10:00:00Z","author":{"bot":false}}
				]`)), nil
			case strings.HasSuffix(r.URL.Path, "/screen.png"):
				return httpResp(200, "image/png", pngBytes), nil
			default:
				return httpResp(404, "", nil), nil
			}
		}),
	}
	defer func() {
		pullHTTPClient = prevClient
		discordBotAuthorized = prevAuth
	}()

	res, err := PullFromRecovered("run-bundle-reg", []hunt.RecoveredSecret{
		{Platform: "discord", CredType: "bot_token", Value: "fake-token"},
	})
	if err != nil {
		t.Fatalf("PullFromRecovered: %v", err)
	}
	if res.BundlePath == "" {
		t.Fatal("expected PullFromRecovered to populate BundlePath")
	}
	defer os.RemoveAll(res.BundlePath)
	st, err := os.Stat(res.BundlePath)
	if err != nil || !st.IsDir() {
		t.Fatalf("BundlePath %q is not a directory on disk: %v", res.BundlePath, err)
	}
	if len(res.BundleFiles) == 0 {
		t.Fatal("expected PullFromRecovered to populate BundleFiles")
	}
	entries := readDirEntries(t, res.BundlePath)
	if !bytes.Equal(entries["discord/111111111111111111/l3-agent/102_screen.png"], pngBytes) {
		t.Fatalf("expected screenshot inside returned BundlePath dir; keys=%v", mapKeys(entries))
	}
	if len(entries["manifest.json"]) == 0 {
		t.Fatal("expected manifest.json in BundlePath dir")
	}
}

func mapKeys(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
