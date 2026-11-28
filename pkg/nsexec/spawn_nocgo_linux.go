//go:build linux && !cgo

package nsexec

// Spawn requires cgo on Linux to safely clone3 and execve without running the
// Go runtime in the child process.
func (h *Handle) Spawn(_ *SpawnSpec) (int, error) {
	return -1, ErrUnsupported
}

// Wait requires cgo on Linux.
func (h *Handle) Wait(_ int) (WaitResult, error) {
	return WaitResult{}, ErrUnsupported
}
