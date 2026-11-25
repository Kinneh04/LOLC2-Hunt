package detect

// ActionableMatchCount returns how many matches should promote static_credentials_on_loaded_module.
func ActionableMatchCount(matches []Match) int {
	if len(matches) == 0 {
		return 0
	}
	types := map[string]struct{}{}
	for _, m := range matches {
		types[m.CredType] = struct{}{}
	}
	n := 0
	for _, m := range matches {
		switch m.CredType {
		case "bot_token", "pat", "webhook", "string_session":
			n++
		case "api_hash":
			n++
		case "api_id":
			if _, ok := types["api_hash"]; ok {
				n++
			} else if _, ok := types["string_session"]; ok {
				n++
			} else if _, ok := types["bot_token"]; ok {
				n++
			}
		}
	}
	return n
}