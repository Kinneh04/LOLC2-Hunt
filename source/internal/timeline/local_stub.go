//go:build !windows

package timeline

func LocalStagingPaths() []string { return nil }

const DefaultTimelineProcessRegex = ``

func CollectLocalFiles(platform string, paths []string) []Candidate { return nil }

func CollectFromProcessMemory(platform string, processRegex string) ([]Candidate, error) {
	return nil, nil
}
