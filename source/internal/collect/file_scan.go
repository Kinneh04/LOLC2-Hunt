package collect

import (
	"fmt"
	"os"
	"path/filepath"
)

const defaultMaxFileScan = 128 * 1024 * 1024

func ReadFileForScan(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("is a directory")
	}
	max := int64(defaultMaxFileScan)
	if info.Size() > max {
		return ReadFileLimited(path, max)
	}
	return os.ReadFile(path)
}

func ExpandScanPaths(paths []string) ([]string, error) {
	var out []string
	seen := make(map[string]struct{})
	for _, p := range paths {
		p = filepath.Clean(p)
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if info.IsDir() {
			err := filepath.WalkDir(p, func(path string, d os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() {
					return nil
				}
				if _, ok := seen[path]; ok {
					return nil
				}
				seen[path] = struct{}{}
				out = append(out, path)
				return nil
			})
			if err != nil {
				return nil, err
			}
			continue
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	return out, nil
}
