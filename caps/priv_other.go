//go:build !unix && !windows

package caps

func isPrivileged() bool     { return false }
func rawEnginePrereqs() bool { return false }
