package hunt

import (
	"testing"

	"cleanroom/lolc2-hunt/internal/output"
)

func TestMergeConfirmedScriptHostConn(t *testing.T) {
	conns := []output.ConnectionFinding{
		{
			Process:      output.ProcessInfo{PID: 9999, Name: "powershell.exe"},
			PlatformHint: "telegram",
			Signals:      []string{"script_host_outbound_tcp", "c2_platform_hint:telegram"},
		},
	}
	merged := mergeConfirmedPIDs(nil, conns, map[int]string{9999: "telegram"}, nil, nil, nil)
	if _, ok := merged[9999]; !ok {
		t.Fatal("expected powershell telegram conn to confirm")
	}
}

func TestMergeConfirmedStaticOnPython(t *testing.T) {
	mods := []output.ModuleFinding{
		{
			Process: output.ProcessInfo{PID: 100, Name: "python.exe"},
			Signals: []string{"static_credentials_on_loaded_module"},
		},
	}
	merged := mergeConfirmedPIDs(mods, nil, nil, nil, nil, nil)
	if _, ok := merged[100]; !ok {
		t.Fatal("python with static creds should confirm")
	}
}