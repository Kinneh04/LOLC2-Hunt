package hunt

import "strings"

func isNonStandardBinaryPath(imagePath string) bool {
	pl := strings.ToLower(strings.TrimSpace(imagePath))
	if pl == "" {
		return false
	}
	if !strings.ContainsAny(pl, `/\`) {
		return false
	}
	if isUserWritablePath(imagePath) {
		return true
	}
	for _, std := range []string{
		`\program files\`,
		`\program files (x86)\`,
		`\windows\system32\`,
		`\windows\syswow64\`,
		`\windows\systemapps\`,
		`\windows\uus\`,
		`\windows\immersivecontrolpanel\`,
		`\windows\servicing\`,
		`\windows\sysnative\`,
	} {
		if strings.Contains(pl, std) {
			return false
		}
	}
	if strings.HasSuffix(pl, `\windows\explorer.exe`) {
		return false
	}
	return true
}