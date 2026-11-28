//go:build linux

package nsexec

import (
	"errors"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	usernsIDMapSizeVer0 = 40

	ioctlGetNSFD      = 0xB901
	ioctlShareNSFD    = 0xB902
	fsconfigSetNsexec = 9
)

// usernsIDMap matches struct userns_idmap in linux/nsfs.h (40 bytes).
type usernsIDMap struct {
	nrUIDExtents    uint32
	nrGIDExtents    uint32
	nrProjidExtents uint32
	reserved        uint32
	uidExtents      uint64
	gidExtents      uint64
	projidExtents   uint64
}

func sysUsernsSetIDMap() uintptr {
	switch runtime.GOARCH {
	case "mips", "mipsle":
		return 4000 + 473
	case "mips64", "mips64le":
		return 5000 + 473
	default:
		return 473
	}
}

func sysNsexecOpen() uintptr {
	switch runtime.GOARCH {
	case "mips", "mipsle":
		return 4000 + 474
	case "mips64", "mips64le":
		return 5000 + 474
	default:
		return 474
	}
}

// IsUnsupported reports whether err indicates that userns_set_idmap(2) or
// nsexec_open(2) is unavailable on the running kernel.
func IsUnsupported(err error) bool {
	return errors.Is(err, ErrUnsupported) ||
		errors.Is(err, unix.ENOSYS) ||
		errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ENOTTY)
}

func extentsPtr(extents []IDMapExtent) uint64 {
	if len(extents) == 0 {
		return 0
	}
	return uint64(uintptr(unsafe.Pointer(&extents[0])))
}

// SetUsernsIDMap atomically configures UID, GID, and project ID extents (and
// the setgroups policy when gidMap is non-empty) on a CLONE_NEWUSER nsfs file
// descriptor via userns_set_idmap(2). All slices are borrowed for the duration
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

	req := usernsIDMap{
		nrUIDExtents:    uint32(len(uidMap)),
		nrGIDExtents:    uint32(len(gidMap)),
		nrProjidExtents: uint32(len(projidMap)),
		uidExtents:      extentsPtr(uidMap),
		gidExtents:      extentsPtr(gidMap),
		projidExtents:   extentsPtr(projidMap),
	}

	_, _, errno := unix.Syscall6(
		sysUsernsSetIDMap(),
		uintptr(fd),
		uintptr(unsafe.Pointer(&req)),
		usernsIDMapSizeVer0,
		uintptr(flags),
		0,
		0,
	)
	runtime.KeepAlive(uidMap)
	runtime.KeepAlive(gidMap)
	runtime.KeepAlive(projidMap)
	runtime.KeepAlive(&req)
	if errno != 0 {
		return errno
	}
	return nil
}
