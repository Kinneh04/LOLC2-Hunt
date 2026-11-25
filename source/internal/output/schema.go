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

type ConnectionFinding struct {
	SchemaVersion int         `json:"schema_version"`
	RecordType    string      `json:"record_type"`
	RunID         string      `json:"run_id"`
	Host          string      `json:"host"`
	Process       ProcessInfo `json:"process"`
	Remote        string      `json:"remote"`
	RemoteHost    string      `json:"remote_host,omitempty"`
	PlatformHint  string      `json:"platform_hint,omitempty"`
	State         string      `json:"state,omitempty"`
	Signals       []string    `json:"signals,omitempty"`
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

type Attachment struct {
	Filename    string `json:"filename"`
	ContentType string `json:"content_type,omitempty"`
	SizeBytes   int64  `json:"size_bytes,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	BundlePath  string `json:"bundle_path,omitempty"`
	SourceURL   string `json:"source_url,omitempty"`
}

type CommandTimeline struct {
	SchemaVersion    int          `json:"schema_version"`
	RecordType       string       `json:"record_type"`
	RunID            string       `json:"run_id"`
	Platform         string       `json:"platform"`
	Source           string       `json:"source"`
	Content          string       `json:"content"`
	ContentMasked    string       `json:"content_masked,omitempty"`
	ContentSHA256    string       `json:"content_sha256"`
	ParsedCommand    string       `json:"parsed_command"`
	EvidencePath     string       `json:"evidence_path"`
	TimestampUTC     string       `json:"timestamp_utc,omitempty"`
	Direction        string       `json:"direction,omitempty"`
	ShellReply       string       `json:"shell_reply,omitempty"`
	ShellReplySHA256 string       `json:"shell_reply_sha256,omitempty"`
	Attachments      []Attachment `json:"attachments,omitempty"`
}

type ArtifactFile struct {
	RelPath   string `json:"rel_path"`
	AbsPath   string `json:"abs_path"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
}

type RunSummary struct {
	SchemaVersion           int            `json:"schema_version"`
	RecordType              string         `json:"record_type"`
	RunID                   string         `json:"run_id"`
	Profile                 string         `json:"profile"`
	ProcessesScanned        int            `json:"processes_scanned"`       // processes enumerated on host
	MemoryProcessScans      int            `json:"memory_process_scans"`    // full memory reads performed
	ModuleProcessesScanned  int            `json:"module_processes_scanned,omitempty"`
	FindingsCount           int            `json:"findings_count"`
	ModuleFindingsCount     int            `json:"module_findings_count,omitempty"`
	ConnectionFindingsCount int            `json:"connection_findings_count,omitempty"`
	TimelineCount           int            `json:"timeline_count"`
	PartialFailure          bool           `json:"partial_failure"`
	Errors                  []string       `json:"errors,omitempty"`
	DurationMS              int64          `json:"duration_ms"`
	ModulePhaseMS           int64          `json:"module_phase_ms,omitempty"`
	MemoryPhaseMS           int64          `json:"memory_phase_ms,omitempty"`
	TimelinePhaseMS         int64          `json:"timeline_phase_ms,omitempty"`
	ArtifactBundlePath      string         `json:"artifact_bundle_path,omitempty"`
	ArtifactFiles           []ArtifactFile `json:"artifact_files,omitempty"`
}
