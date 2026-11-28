package runfd

import "errors"

// Flags for SetUsernsIDMap.
const (
	SetgroupsAllowed uint32 = 1 << 0
)

// Flags for Open.
const (
	Autokill uint32 = 0x00000001
)

// Mount and process flags for runfd operations.
const (
	MoveMountTMntns uint32 = 0x00000080
	MoveMountClone  uint32 = 0x00000400

	CloneIntoRunfd uint64 = 1 << 38
	PRunfd         int    = 4
)

// ErrUnsupported indicates that the running kernel or platform does not
// support the requested runfd or userns_set_idmap operation.
var ErrUnsupported = errors.New("runfd operation not supported")

// IDMapExtent describes a single contiguous ID mapping range for
// NS_SET_IDMAP, matching struct userns_idmap_extent in linux/nsfs.h.
type IDMapExtent struct {
	First      uint32
	LowerFirst uint32
	Count      uint32
	Reserved   uint32
}

// SpawnSpec describes a process to spawn directly into a run via
// clone3(CLONE_INTO_RUN) followed immediately by execve(2). All slices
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

// WaitResult reports the exit information of a run init process returned
// by waitid(P_RUNFD).
type WaitResult struct {
	PID        int
	ExitStatus int
	Signal     int
}
