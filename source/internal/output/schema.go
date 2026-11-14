package output

const SchemaVersion = 1

type ProcessInfo struct {
	PID         int    `json:"pid"`
	PPID        int    `json:"ppid"`
	Name        string `json:"name"`
	Path        string `json:"path"`
	CommandLine string `json:"command_line,omitempty"`
	SignerStatus string `json:"signer_status,omitempty"`
	User        string `json:"user,omitempty"`
}

type Credential struct {
	Platform       string   `json:"platform"`
	CredType       string   `json:"cred_type"`
	State          string   `json:"state"`
	MaskedValue    string   `json:"masked_value"`
	SHA256         string   `json:"sha256"`
	RelatedContext []string `json:"related_context,omitempty"`
}

type ModuleInfo struct {
	Name         string `json:"name"`
	Path         string `json:"path"`
	SignerStatus string `json:"signer_status,omitempty"`
	Signed       bool   `json:"signed"`
	ModifiedUTC  string `json:"modified_utc,omitempty"`
	SizeBytes         int64 `json:"size_bytes,omitempty"`
	StaticCredCount   int   `json:"static_cred_count,omitempty"`
}

type ModuleFinding struct {
	SchemaVersion int          `json:"schema_version"`
	RecordType    string       `json:"record_type"`
	RunID         string       `json:"run_id"`
	Host          string       `json:"host"`
	Process       ProcessInfo  `json:"process"`
	Module        ModuleInfo   `json:"module"`
	Signals       []string     `json:"signals,omitempty"`
}

type CredentialFinding struct {
	SchemaVersion int         `json:"schema_version"`
	RecordType    string      `json:"record_type"`
	RunID         string      `json:"run_id"`
	Host          string      `json:"host"`
	Process       ProcessInfo `json:"process"`
	Credential    Credential  `json:"credential"`
	Signals       []string    `json:"signals,omitempty"`
}

type CommandTimeline struct {
	SchemaVersion int    `json:"schema_version"`
	RecordType    string `json:"record_type"`
	RunID         string `json:"run_id"`
	Platform      string `json:"platform"`
	Source        string `json:"source"`
	ContentMasked string `json:"content_masked"`
	ContentSHA256 string `json:"content_sha256"`
	ParsedCommand string `json:"parsed_command"`
	EvidencePath  string `json:"evidence_path"`
	TimestampUTC  string `json:"timestamp_utc,omitempty"`
	Direction     string `json:"direction,omitempty"`
}

type RunSummary struct {
	SchemaVersion      int      `json:"schema_version"`
	RecordType         string   `json:"record_type"`
	RunID              string   `json:"run_id"`
	Profile            string   `json:"profile"`
	ProcessesScanned   int      `json:"processes_scanned"`
	FindingsCount      int      `json:"findings_count"`
	ModuleFindingsCount int     `json:"module_findings_count,omitempty"`
	TimelineCount      int      `json:"timeline_count"`
	PartialFailure     bool     `json:"partial_failure"`
	Errors             []string `json:"errors,omitempty"`
	DurationMS         int64    `json:"duration_ms"`
	ArtifactBundlePath string   `json:"artifact_bundle_path,omitempty"`
}
