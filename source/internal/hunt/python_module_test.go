package hunt

import "testing"

func TestIsPythonStdlibModule(t *testing.T) {
	if !isPythonStdlibModule(`C:\Users\user\AppData\Local\Programs\Python\Python315\DLLs\_ssl.pyd`) {
		t.Fatal("expected DLLs pyd to be stdlib")
	}
	if isPythonStdlibModule(`C:\Users\user\Downloads\DF\version.dll`) {
		t.Fatal("user hijack dll should not be stdlib")
	}
}