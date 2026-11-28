//go:build linux

package nsexec

import (
	"fmt"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

var availableOnce = sync.OnceValue(func() bool {
	h, err := Open(0)
	if err != nil {
		return false
	}
	_ = h.Close()
	return true
})

// Available reports whether nsexec_open(2) is supported by the running
// kernel.
func Available() bool {
	return availableOnce()
}

// Handle owns a Linux nsexec control file descriptor returned by
// nsexec_open(2). Callers must release it with Close.
type Handle struct {
	fd int
}

// Open allocates a new nsexec instance via nsexec_open(2). The returned
// Handle is owned by the caller and must be released with Close.
func Open(flags uint32) (*Handle, error) {
	r1, _, errno := unix.Syscall(sysNsexecOpen(), uintptr(flags), 0, 0)
	if errno != 0 {
		return nil, errno
	}
	return &Handle{fd: int(r1)}, nil
}

// Fd returns the underlying nsexec control file descriptor, which remains
// owned by Handle.
func (h *Handle) Fd() int {
	if h == nil {
		return -1
	}
	return h.fd
}

// Close releases the underlying nsexec file descriptor. Close is idempotent.
func (h *Handle) Close() error {
	if h == nil || h.fd < 0 {
		return nil
	}
	fd := h.fd
	h.fd = -1
	return unix.Close(fd)
}

// GetNSFD opens a caller-owned O_CLOEXEC nsfs file for the member namespace
// identified by nstype (e.g. unix.CLONE_NEWUSER or unix.CLONE_NEWNS).
func (h *Handle) GetNSFD(nstype uintptr) (*os.File, error) {
	if h == nil || h.fd < 0 {
		return nil, unix.EBADF
	}
	r1, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(h.fd), ioctlGetNSFD, nstype)
	if errno != 0 {
		return nil, errno
	}
	return os.NewFile(r1, fmt.Sprintf("nsexec-ns-%#x", nstype)), nil
}

// ShareNSFD replaces the corresponding member namespace of h with nsFD while
// the nsexec is in NSEXEC_INIT. nsFD is borrowed for the duration of the
// call.
func (h *Handle) ShareNSFD(nsFD int) error {
	if h == nil || h.fd < 0 || nsFD < 0 {
		return unix.EBADF
	}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(h.fd), ioctlShareNSFD, uintptr(nsFD))
	if errno != 0 {
		return errno
	}
	return nil
}

// ShareNamespacePath opens path and shares it into h via NSEXEC_SHARE_NSFD.
func (h *Handle) ShareNamespacePath(path string) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return h.ShareNSFD(fd)
}

// MountFS mounts an nsexec-capable filesystem (such as proc, tmpfs, ramfs,
// devpts, or mqueue) bound to h via FSCONFIG_SET_NSEXEC and returns a
// caller-owned detached mount file.
func (h *Handle) MountFS(fstype string, strOpts map[string]string, flagOpts []string, attrFlags uint32) (*os.File, error) {
	if h == nil || h.fd < 0 {
		return nil, unix.EBADF
	}
	fsfd, err := unix.Fsopen(fstype, unix.FSOPEN_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("fsopen %s: %w", fstype, err)
	}
	defer unix.Close(fsfd)

	_, _, errno := unix.Syscall6(
		unix.SYS_FSCONFIG,
		uintptr(fsfd),
		fsconfigSetNsexec,
		0,
		0,
		uintptr(h.fd),
		0,
	)
	if errno != 0 {
		return nil, fmt.Errorf("fsconfig FSCONFIG_SET_NSEXEC %s: %w", fstype, errno)
	}

	for k, v := range strOpts {
		if err := unix.FsconfigSetString(fsfd, k, v); err != nil {
			return nil, fmt.Errorf("fsconfig %s %s=%s: %w", fstype, k, v, err)
		}
	}
	for _, flag := range flagOpts {
		if err := unix.FsconfigSetFlag(fsfd, flag); err != nil {
			return nil, fmt.Errorf("fsconfig %s %s: %w", fstype, flag, err)
		}
	}
	if err := unix.FsconfigCreate(fsfd); err != nil {
		return nil, fmt.Errorf("fsconfig create %s: %w", fstype, err)
	}

	mntfd, err := unix.Fsmount(fsfd, unix.FSMOUNT_CLOEXEC, int(attrFlags))
	if err != nil {
		return nil, fmt.Errorf("fsmount %s: %w", fstype, err)
	}
	return os.NewFile(uintptr(mntfd), "fsmount-"+fstype), nil
}

// AttachMount attaches a detached mount (for example from MountFS) into a
// target mount namespace file descriptor using MOVE_MOUNT_T_MNTNS.
func AttachMount(mntnsFD, fromDirFD int, fromPath, toPath string, flags uint32) error {
	if mntnsFD < 0 {
		return unix.EBADF
	}
	return unix.MoveMount(fromDirFD, fromPath, mntnsFD, toPath, int(flags|MoveMountTMntns))
}

// CloneMount recursively loopback-clones fromPath from the caller's mount
// namespace into mntnsFD at toPath using MOVE_MOUNT_T_MNTNS|MOVE_MOUNT_CLONE.
func CloneMount(mntnsFD, fromDirFD int, fromPath, toPath string) error {
	if mntnsFD < 0 {
		return unix.EBADF
	}
	return unix.MoveMount(fromDirFD, fromPath, mntnsFD, toPath, int(MoveMountTMntns|MoveMountClone))
}

// SendSignal delivers sig to all thread groups in the running nsexec via
// pidfd_send_signal(2).
func (h *Handle) SendSignal(sig unix.Signal) error {
	if h == nil || h.fd < 0 {
		return unix.EBADF
	}
	return unix.PidfdSendSignal(h.fd, sig, nil, 0)
}
