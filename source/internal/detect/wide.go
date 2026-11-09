package detect

// utf16LEASCII strips high bytes from UTF-16-LE runs so regex can match "wide" embedded strings.
func utf16LEASCII(data []byte) []byte {
	if len(data) < 4 {
		return nil
	}
	var out []byte
	for i := 0; i+1 < len(data); i += 2 {
		lo, hi := data[i], data[i+1]
		if hi != 0 {
			continue
		}
		if lo >= 32 && lo <= 126 {
			out = append(out, lo)
		} else if lo == 0 {
			out = append(out, '\n')
		}
	}
	return out
}
