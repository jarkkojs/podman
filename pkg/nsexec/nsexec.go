package nsexec

import "errors"

// Flags for SetUsernsIDMap.
const (
	SetgroupsAllowed uint32 = 1 << 0
)

// Flags for Open.
const (
	Autokill uint32 = 0x00000001
)

// Mount and process flags for nsexec operations.
const (
	MoveMountTMntns uint32 = 0x00000080
	MoveMountClone  uint32 = 0x00000400

	CloneIntoNsexec uint64 = 1 << 38
	PNsexec         int    = 4
)

// ErrUnsupported indicates that the running kernel or platform does not
// support the requested nsexec or userns_set_idmap operation.
var ErrUnsupported = errors.New("nsexec operation not supported")

// IDMapExtent describes a single contiguous ID mapping range for
// userns_set_idmap(2), matching struct userns_idmap_extent in linux/nsfs.h.
type IDMapExtent struct {
	First      uint32
	LowerFirst uint32
	Count      uint32
	Reserved   uint32
}

// SpawnSpec describes a process to spawn directly into an nsexec via
// clone3(CLONE_INTO_NSEXEC) followed immediately by execve(2). All slices
// and file descriptors are borrowed for the duration of Spawn.
type SpawnSpec struct {
	Path            string
	Args            []string
	Env             []string
	Cwd             string
	Hostname        string
	UID             uint32
	GID             uint32
	AdditionalGIDs  []uint32
	Umask           *uint32
	NoNewPrivileges bool
	CgroupFD        int
	StdinFD         int
	StdoutFD        int
	StderrFD        int
}

// WaitResult reports the exit information of an nsexec init process returned
// by waitid(P_NSEXEC).
type WaitResult struct {
	PID        int
	ExitStatus int
	Signal     int
}
