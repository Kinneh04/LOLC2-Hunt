package timeline

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"

	"cleanroom/lolc2-hunt/internal/output"
)

const (
	maxAttachmentBytes        int64 = 10 << 20 // 10 MiB per file/image
	maxAttachmentsPerPlatform       = 50
)

type attachmentBudget struct {
	mu    sync.Mutex
	count int
	max   int
}

func newAttachmentBudget(max int) *attachmentBudget {
	if max <= 0 {
		max = maxAttachmentsPerPlatform
	}
	return &attachmentBudget{max: max}
}

func (b *attachmentBudget) take() bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.count >= b.max {
		return false
	}
	b.count++
	return true
}

func sanitizeFilename(name string) string {
	name = strings.TrimSpace(name)
	name = strings.ReplaceAll(name, "\\", "/")
	name = path.Base(name)
	if name == "" || name == "." || name == "/" || name == ".." {
		return "file.bin"
	}
	var sb strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '-', r == '_':
			sb.WriteRune(r)
		default:
			sb.WriteByte('_')
		}
	}
	out := strings.Trim(sb.String(), "._")
	if out == "" {
		return "file.bin"
	}
	if len(out) > 96 {
		ext := path.Ext(out)
		if len(ext) > 16 {
			ext = ""
		}
		out = out[:96-len(ext)] + ext
	}
	return out
}

func filenameFromURL(rawURL, fallback string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err == nil && u.Path != "" {
		base := path.Base(u.Path)
		if base != "" && base != "." && base != "/" {
			return sanitizeFilename(base)
		}
	}
	return sanitizeFilename(fallback)
}

func sha256BytesHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func downloadBounded(rawURL string, headers map[string]string, maxBytes int64) ([]byte, string, error) {
	if maxBytes <= 0 {
		maxBytes = maxAttachmentBytes
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := pullHTTPClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("download %s: status %d", rawURL, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, "", err
	}
	if int64(len(data)) > maxBytes {
		return nil, "", fmt.Errorf("download %s exceeds %d bytes", rawURL, maxBytes)
	}
	ct := strings.TrimSpace(resp.Header.Get("Content-Type"))
	if semi := strings.IndexByte(ct, ';'); semi > 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	return data, ct, nil
}

func saveAttachmentToBundle(
	bundle *BundleWriter,
	budget *attachmentBudget,
	relPath, filename, contentType, rawURL string,
	headers map[string]string,
) (output.Attachment, bool) {
	att := output.Attachment{
		Filename:    sanitizeFilename(filename),
		ContentType: contentType,
		SourceURL:   rawURL,
	}
	if rawURL == "" {
		return att, false
	}
	if budget != nil && !budget.take() {
		return att, true
	}
	data, ct, err := downloadBounded(rawURL, headers, maxAttachmentBytes)
	if err != nil || len(data) == 0 {
		return att, true
	}
	if att.ContentType == "" && ct != "" {
		att.ContentType = ct
	}
	att.SizeBytes = int64(len(data))
	att.SHA256 = sha256BytesHex(data)
	if bundle != nil && relPath != "" {
		if err := bundle.WriteBytes(relPath, data); err == nil {
			att.BundlePath = relPath
		}
	}
	return att, true
}

// extractMarkdownFileURLs pulls image/file URLs from GitHub issue comments:
// markdown images ![alt](url), HTML <img src="url">, and direct GitHub asset/raw links.
var (
	mdImageOrLinkRe = regexp.MustCompile(`!?\[[^\]]*\]\((https?://[^\s)]+)\)`)
	htmlImgSrcRe    = regexp.MustCompile(`(?i)<img[^>]+src=["'](https?://[^"']+)["']`)
	bareAssetURLRe  = regexp.MustCompile(`https?://(?:user-images\.githubusercontent\.com|raw\.githubusercontent\.com|github\.com/user-attachments/assets|objects\.githubusercontent\.com)/[^\s)>"']+`)
)

func extractCommentAttachmentURLs(body string) []string {
	seen := map[string]struct{}{}
	var out []string
	add := func(u string) {
		u = strings.TrimSpace(u)
		if u == "" {
			return
		}
		if _, ok := seen[u]; ok {
			return
		}
		if !isLikelyFileOrImageURL(u) {
			return
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	for _, m := range mdImageOrLinkRe.FindAllStringSubmatch(body, -1) {
		if len(m) >= 2 {
			add(m[1])
		}
	}
	for _, m := range htmlImgSrcRe.FindAllStringSubmatch(body, -1) {
		if len(m) >= 2 {
			add(m[1])
		}
	}
	for _, u := range bareAssetURLRe.FindAllString(body, -1) {
		add(u)
	}
	return out
}

func isLikelyFileOrImageURL(rawURL string) bool {
	low := strings.ToLower(rawURL)
	if strings.Contains(low, "user-images.githubusercontent.com/") ||
		strings.Contains(low, "github.com/user-attachments/assets/") ||
		strings.Contains(low, "raw.githubusercontent.com/") ||
		strings.Contains(low, "cdn.discordapp.com/attachments/") ||
		strings.Contains(low, "media.discordapp.net/attachments/") {
		return true
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	ext := strings.ToLower(path.Ext(u.Path))
	switch ext {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg",
		".zip", ".7z", ".tar", ".gz", ".rar",
		".pdf", ".txt", ".log", ".csv", ".json", ".xml", ".bin", ".dat",
		".doc", ".docx", ".xls", ".xlsx", ".exe", ".dll", ".ps1", ".py":
		return true
	}
	return false
}
