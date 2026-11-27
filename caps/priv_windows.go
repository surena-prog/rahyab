//go:build windows

package caps

import "golang.org/x/sys/windows"

func isPrivileged() bool { return windows.GetCurrentProcessToken().IsElevated() }

// rawEnginePrereqs: winws2 ships WinDivert next to the binary.
func rawEnginePrereqs() bool { return true }
