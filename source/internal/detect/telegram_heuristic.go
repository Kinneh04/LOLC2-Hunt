package detect

import "strings"

// TelegramAPIIDPlausible reports whether id matches Telegram api_id shape.
func TelegramAPIIDPlausible(id string) bool {
	return apiIDPlausible(id)
}

// TelegramAPIHashPlausible reports whether hash matches Telegram api_hash shape.
func TelegramAPIHashPlausible(hash string) bool {
	return apiHashPlausible(hash)
}

// TelegramBotTokenPlausible reports whether val matches Telegram bot token shape.
func TelegramBotTokenPlausible(val string) bool {
	return telegramBotTokenPlausible(val)
}

func telegramBotTokenPlausible(val string) bool {
	parts := strings.SplitN(val, ":", 2)
	if len(parts) != 2 {
		return false
	}
	id, secret := parts[0], parts[1]
	if len(id) < 8 || len(id) > 12 {
		return false
	}
	if botIDDigitPatternReject(id) {
		return false
	}
	for _, c := range id {
		if c < '0' || c > '9' {
			return false
		}
	}
	if len(secret) < 33 || len(secret) > 48 {
		return false
	}
	if distinctCharCount(secret) < 10 {
		return false
	}
	hasUpper, hasLower, hasDigit := false, false, false
	for _, c := range secret {
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '_' || c == '-':
		default:
			return false
		}
	}
	return hasUpper && hasLower && hasDigit
}

// ScanTelegramContext is disabled; context keywords produced session_ref false positives.
func ScanTelegramContext(_ []byte) []Match {
	return nil
}