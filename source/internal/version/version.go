package version

const (
	Name          = "lolc2-hunt"
	SchemaVersion = 1
	Build         = "dev"
)

func String() string {
	return Name + " " + Build + " (schema_version=" + itoa(SchemaVersion) + ")"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
