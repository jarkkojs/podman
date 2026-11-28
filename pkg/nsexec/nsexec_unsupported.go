//go:build !linux

package nsexec

import (
	"errors"
	"os"
	"syscall"
)

// Handle is a stub on non-Linux platforms.
type Handle struct{}

// Available reports whether nsexec_open(2) is supported.
func Available() bool {
	return false
}

// IsUnsupported reports whether err indicates lack of kernel support.
func IsUnsupported(err error) bool {
	return errors.Is(err, ErrUnsupported)
}

// SetUsernsIDMap is unsupported on non-Linux platforms.
func SetUsernsIDMap(_ int, _, _, _ []IDMapExtent, _ uint32) error {
	return ErrUnsupported
}

// Open is unsupported on non-Linux platforms.
func Open(_ uint32) (*Handle, error) {
	return nil, ErrUnsupported
}

// Fd returns -1 on non-Linux platforms.
func (h *Handle) Fd() int {
	return -1
}

// Close is a no-op on non-Linux platforms.
func (h *Handle) Close() error {
	return nil
}

// GetNSFD is unsupported on non-Linux platforms.
func (h *Handle) GetNSFD(_ uintptr) (*os.File, error) {
	return nil, ErrUnsupported
}

// ShareNSFD is unsupported on non-Linux platforms.
func (h *Handle) ShareNSFD(_ int) error {
	return ErrUnsupported
}

// ShareNamespacePath is unsupported on non-Linux platforms.
func (h *Handle) ShareNamespacePath(_ string) error {
	return ErrUnsupported
}

// MountFS is unsupported on non-Linux platforms.
func (h *Handle) MountFS(_ string, _ map[string]string, _ []string, _ uint32) (*os.File, error) {
	return nil, ErrUnsupported
}

// AttachMount is unsupported on non-Linux platforms.
func AttachMount(_, _ int, _, _ string, _ uint32) error {
	return ErrUnsupported
}

// CloneMount is unsupported on non-Linux platforms.
func CloneMount(_, _ int, _, _ string) error {
	return ErrUnsupported
}

// SendSignal is unsupported on non-Linux platforms.
func (h *Handle) SendSignal(_ syscall.Signal) error {
	return ErrUnsupported
}

// Spawn is unsupported on non-Linux platforms.
func (h *Handle) Spawn(_ *SpawnSpec) (int, error) {
	return -1, ErrUnsupported
}

// Wait is unsupported on non-Linux platforms.
func (h *Handle) Wait(_ int) (WaitResult, error) {
	return WaitResult{}, ErrUnsupported
}
