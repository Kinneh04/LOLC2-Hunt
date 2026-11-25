package hunt

import "cleanroom/lolc2-hunt/internal/output"

type Options struct {
	Mode  string
	RunID string
}

type Result struct {
	Findings               []output.CredentialFinding
	ModuleFindings         []output.ModuleFinding
	ConnectionFindings     []output.ConnectionFinding
	Recovered              []RecoveredSecret
	Errors                 []string
	Procs                  int
	MemoryProcessScans     int
	ModuleProcessesScanned int
	ModulePhaseMS          int64
	MemoryPhaseMS          int64
}