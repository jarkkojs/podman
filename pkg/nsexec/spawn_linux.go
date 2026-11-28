//go:build linux && cgo

package nsexec

/*
#cgo CFLAGS: -Wall -Werror
#include <stdlib.h>
#include "spawn_linux.h"
*/
import "C"

import (
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func makeCStringArray(items []string) (**C.char, func()) {
	ptrSize := unsafe.Sizeof((*C.char)(nil))
	buf := C.calloc(C.size_t(len(items)+1), C.size_t(ptrSize))
	if buf == nil {
		panic("calloc failed")
	}
	slice := unsafe.Slice((**C.char)(buf), len(items)+1)
	for i, s := range items {
		slice[i] = C.CString(s)
	}
	slice[len(items)] = nil
	cleanup := func() {
		for i := range items {
			C.free(unsafe.Pointer(slice[i]))
		}
		C.free(buf)
	}
	return (**C.char)(buf), cleanup
}

// Spawn launches a process directly into h via clone3(CLONE_INTO_NSEXEC) and
// execve(2) without an embryonic intermediate state. Returns the host-visible
// PID of the spawned process.
func (h *Handle) Spawn(spec *SpawnSpec) (int, error) {
	if h == nil || h.fd < 0 {
		return -1, unix.EBADF
	}
	if spec == nil || spec.Path == "" {
		return -1, unix.EINVAL
	}

	args := spec.Args
	if len(args) == 0 {
		args = []string{spec.Path}
	}

	var devNull *os.File
	resolveStdio := func(fd int) (int, error) {
		if fd >= 0 {
			return fd, nil
		}
		if devNull == nil {
			f, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
			if err != nil {
				return -1, err
			}
			devNull = f
		}
		return int(devNull.Fd()), nil
	}
	defer func() {
		if devNull != nil {
			_ = devNull.Close()
		}
	}()

	stdinFD, err := resolveStdio(spec.StdinFD)
	if err != nil {
		return -1, err
	}
	stdoutFD, err := resolveStdio(spec.StdoutFD)
	if err != nil {
		return -1, err
	}
	stderrFD, err := resolveStdio(spec.StderrFD)
	if err != nil {
		return -1, err
	}

	cPath := C.CString(spec.Path)
	defer C.free(unsafe.Pointer(cPath))

	var cCwd *C.char
	if spec.Cwd != "" {
		cCwd = C.CString(spec.Cwd)
		defer C.free(unsafe.Pointer(cCwd))
	}

	var cHostname *C.char
	if spec.Hostname != "" {
		cHostname = C.CString(spec.Hostname)
		defer C.free(unsafe.Pointer(cHostname))
	}

	cArgv, freeArgv := makeCStringArray(args)
	defer freeArgv()

	cEnvp, freeEnvp := makeCStringArray(spec.Env)
	defer freeEnvp()

	var cGroups *C.gid_t
	var gids []C.gid_t
	if len(spec.AdditionalGIDs) > 0 {
		gids = make([]C.gid_t, len(spec.AdditionalGIDs))
		for i, g := range spec.AdditionalGIDs {
			gids[i] = C.gid_t(g)
		}
		cGroups = &gids[0]
	}

	params := C.struct_nsexec_spawn_params{
		nsexec_fd: C.int(h.fd),
		cgroup_fd: C.int(spec.CgroupFD),
		stdin_fd:  C.int(stdinFD),
		stdout_fd: C.int(stdoutFD),
		stderr_fd: C.int(stderrFD),
		uid:       C.uid_t(spec.UID),
		gid:       C.gid_t(spec.GID),
		ngroups:   C.size_t(len(gids)),
		groups:    cGroups,
		cwd:       cCwd,
		hostname:  cHostname,
		path:      cPath,
		argv:      cArgv,
		envp:      cEnvp,
	}
	if spec.NoNewPrivileges {
		params.no_new_privs = 1
	}
	if spec.Umask != nil {
		params.has_umask = 1
		params.umask_val = C.uint32_t(*spec.Umask)
	}

	var errNum C.int
	pid := C.nsexec_spawn_c(&params, &errNum)
	runtime.KeepAlive(gids)
	if pid < 0 {
		return -1, syscall.Errno(errNum)
	}
	return int(pid), nil
}

// Wait waits for the nsexec init process to terminate via waitid(P_NSEXEC)
// without consuming the exit status for other observers.
func (h *Handle) Wait(options int) (WaitResult, error) {
	if h == nil || h.fd < 0 {
		return WaitResult{}, unix.EBADF
	}
	var cPID, cStatus, cSig, cErr C.int
	rc := C.nsexec_wait_c(C.int(h.fd), C.int(options), &cPID, &cStatus, &cSig, &cErr)
	if rc < 0 {
		return WaitResult{}, syscall.Errno(cErr)
	}
	return WaitResult{
		PID:        int(cPID),
		ExitStatus: int(cStatus),
		Signal:     int(cSig),
	}, nil
}
