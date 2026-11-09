package output

type CommandTimeline struct {
	SchemaVersion    int        `json:"schema_version"`
	RecordType       RecordType `json:"record_type"`
	RunID            string     `json:"run_id,omitempty"`
	Host             string     `json:"host"`
	Platform         string     `json:"platform"`
	Source           string     `json:"source"`
	ChannelOrContext string     `json:"channel_or_context,omitempty"`
	TimestampUTC     string     `json:"timestamp_utc,omitempty"`
	Direction        string     `json:"direction"`
	ContentMasked    string     `json:"content_masked"`
	ContentSHA256    string     `json:"content_sha256"`
	ParsedCommand    string     `json:"parsed_command,omitempty"`
	EvidencePath     string     `json:"evidence_path,omitempty"`
	ProcessName      string     `json:"process_name,omitempty"`
	Signals          []string   `json:"signals,omitempty"`
}
