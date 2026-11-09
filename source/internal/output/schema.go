package output

import "lolc2-hunt/internal/version"

const SchemaVersion = version.SchemaVersion

type RecordType string

const (
	RecordRunSummary        RecordType = "run_summary"
	RecordCredentialFinding RecordType = "credential_finding"
	RecordCommandTimeline   RecordType = "command_timeline"
	RecordDiagnostic        RecordType = "diagnostic"
)

type ProcessInfo struct {
	PID          uint32 `json:"pid"`
	PPID         uint32 `json:"ppid"`
	Name         string `json:"name"`
	Path         string `json:"path,omitempty"`
	CommandLine  string `json:"command_line,omitempty"`
	SignerStatus string `json:"signer_status,omitempty"`
	User         string `json:"user,omitempty"`
}

type CredentialInfo struct {
	Platform       string   `json:"platform"`
	Type           string   `json:"cred_type"`
	State          string   `json:"state"`
	MaskedValue    string   `json:"masked_value"`
	SHA256         string   `json:"sha256"`
	RuleName       string   `json:"rule_name,omitempty"`
	RelatedContext []string `json:"related_context,omitempty"`
}

type MemoryInfo struct {
	RegionType string `json:"region_type,omitempty"`
	Protection string `json:"protection,omitempty"`
	Unbacked   bool   `json:"unbacked,omitempty"`
	Base       uint64 `json:"base,omitempty"`
	Size       uint64 `json:"size,omitempty"`
}

type NetworkInfo struct {
	RemoteDomain string   `json:"remote_domain,omitempty"`
	Signals      []string `json:"signals,omitempty"`
}

type CredentialFinding struct {
	SchemaVersion int              `json:"schema_version"`
	RecordType    RecordType       `json:"record_type"`
	RunID         string           `json:"run_id,omitempty"`
	Host          string           `json:"host"`
	Process       ProcessInfo      `json:"process"`
	Credential    CredentialInfo   `json:"credential"`
	Memory        *MemoryInfo      `json:"memory,omitempty"`
	Network       *NetworkInfo     `json:"network,omitempty"`
	Signals       []string         `json:"signals,omitempty"`
}

type RunSummary struct {
	SchemaVersion      int      `json:"schema_version"`
	RecordType         RecordType `json:"record_type"`
	RunID              string   `json:"run_id,omitempty"`
	Host               string   `json:"host"`
	Profile            string   `json:"profile"`
	ProcessesScanned   int      `json:"processes_scanned"`
	FindingsCount      int      `json:"findings_count"`
	TimelineCount      int      `json:"timeline_count,omitempty"`
	ArtifactBundlePath string   `json:"artifact_bundle_path,omitempty"`
	PartialFailure     bool     `json:"partial_failure"`
	SkippedCapabilities []string `json:"skipped_capabilities,omitempty"`
	Errors             []string `json:"errors,omitempty"`
	DurationMs         int64    `json:"duration_ms"`
}

type Diagnostic struct {
	SchemaVersion int        `json:"schema_version"`
	RecordType    RecordType `json:"record_type"`
	Level         string     `json:"level"`
	Message       string     `json:"message"`
}
