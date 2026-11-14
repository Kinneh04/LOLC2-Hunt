package timeline

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type ghComment struct {
	ID        int64  `json:"id"`
	Body      string `json:"body"`
	CreatedAt string `json:"created_at"`
}

func ParseGitHubBundle(bundleRoot string) ([]LocalRow, error) {
	var rows []LocalRow
	_ = filepath.Walk(bundleRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		if !strings.Contains(path, string(filepath.Separator)+"api"+string(filepath.Separator)) {
			return nil
		}
		if !strings.HasSuffix(strings.ToLower(path), ".json") {
			return nil
		}
		if !strings.Contains(strings.ToLower(filepath.Base(path)), "comment") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		var comments []ghComment
		if err := json.Unmarshal(data, &comments); err != nil {
			return nil
		}
		rel, _ := filepath.Rel(bundleRoot, path)
		for _, c := range comments {
			body := strings.TrimSpace(c.Body)
			if body == "" {
				continue
			}
			if row, ok := ParseStagingLine(body, rel); ok {
				row.Platform = "github"
				row.EvidencePath = rel
				rows = append(rows, row)
				continue
			}
			// fenced output blocks are not commands
			if strings.Contains(strings.ToLower(body), "cmd ") {
				norm := strings.TrimSpace(body)
				if strings.HasPrefix(strings.ToLower(norm), "cmd ") {
					rows = append(rows, LocalRow{
						Platform:      "github",
						ParsedCommand: norm,
						Content:       body,
						EvidencePath:  rel,
					})
				}
			}
		}
		return nil
	})
	if len(rows) == 0 {
		return nil, fmt.Errorf("no timeline rows in bundle %s", bundleRoot)
	}
	return rows, nil
}
