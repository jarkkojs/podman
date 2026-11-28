//go:build linux

package runfd

import (
	"errors"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	ioctlSetIDMap  = unsafe.Sizeof(usernsIDMap{})<<16 | 0xb70e // NS_SET_IDMAP without the direction bits.
	ioctlGetNSFD   = unix.NS_GET_USERNS - 0xb701 + 0xb901      // RUNFD_GET_NSFD
	ioctlShareNSFD = unix.NS_GET_USERNS - 0xb701 + 0xb902      // RUNFD_SHARE_NSFD
	fsconfigSetRun = 9
)

// usernsIDMap matches struct userns_idmap in linux/nsfs.h (40 bytes).
type usernsIDMap struct {
	nrUIDExtents    uint32
	nrGIDExtents    uint32
	nrProjidExtents uint32
	flags           uint32
	uidExtents      uint64
	gidExtents      uint64
	projidExtents   uint64
}

func sysRunfd() uintptr {
	switch runtime.GOARCH {
	case "mips", "mipsle":
		return 4000 + 473
	case "mips64", "mips64le":
		return 5000 + 473
	default:
		return 473
	}
}

func nsSetIDMapRequest() uintptr {
	// These architectures use 3 direction bits instead of 2; _IOC_WRITE
	// occupies bit 31 instead of bit 30.
	switch runtime.GOARCH {
	case "mips", "mipsle", "mips64", "mips64le", "ppc", "ppc64", "ppc64le", "sparc64":
		return 1<<31 | ioctlSetIDMap
	default:
		return 1<<30 | ioctlSetIDMap
	}
}

// IsUnsupported reports whether err indicates that NS_SET_IDMAP or
// runfd(2) is unavailable on the running kernel.
func IsUnsupported(err error) bool {
	return errors.Is(err, ErrUnsupported) ||
		errors.Is(err, unix.ENOSYS) ||
		errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ENOTTY)
}

func extentsPtr(pinner *runtime.Pinner, extents []IDMapExtent) uint64 {
	if len(extents) == 0 {
		return 0
	}
	ptr := &extents[0]
	pinner.Pin(ptr) // The kernel receives this pointer as a uint64 inside the ioctl request.
	return uint64(uintptr(unsafe.Pointer(ptr)))
}

// SetUsernsIDMap atomically configures UID, GID, and project ID extents (and
// the setgroups policy when gidMap is non-empty) on a CLONE_NEWUSER nsfs file
// descriptor via NS_SET_IDMAP. All slices are borrowed for the duration
// of the call.
func SetUsernsIDMap(fd int, uidMap, gidMap, projidMap []IDMapExtent, flags uint32) error {
	if fd < 0 {
		return unix.EBADF
	}
	if len(uidMap) == 0 && len(gidMap) == 0 && len(projidMap) == 0 {
		return unix.EINVAL
	}
	if (flags&SetgroupsAllowed) != 0 && len(gidMap) == 0 {
		return unix.EINVAL
	}

	var pinner runtime.Pinner
	defer pinner.Unpin()

	req := usernsIDMap{
		nrUIDExtents:    uint32(len(uidMap)),
		nrGIDExtents:    uint32(len(gidMap)),
		nrProjidExtents: uint32(len(projidMap)),
		flags:           flags,
		uidExtents:      extentsPtr(&pinner, uidMap),
		gidExtents:      extentsPtr(&pinner, gidMap),
		projidExtents:   extentsPtr(&pinner, projidMap),
	}

	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), nsSetIDMapRequest(), uintptr(unsafe.Pointer(&req)))
	if errno != 0 {
		return errno
	}
	return nil
}
