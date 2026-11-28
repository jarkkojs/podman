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
