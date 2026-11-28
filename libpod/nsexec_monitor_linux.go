//go:build !remote && linux

package libpod

import (
	"bufio"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	securejoin "github.com/cyphar/filepath-securejoin"
	spec "github.com/opencontainers/runtime-spec/specs-go"
	"go.podman.io/podman/v6/libpod/define"
	"go.podman.io/podman/v6/pkg/nsexec"
	"go.podman.io/storage/pkg/reexec"
	"golang.org/x/sys/unix"
)

const (
	nsexecMonitorCommand   = "nsexec-monitor"
	nsexecMonitorExitError = 127
	nsexecControlSockName  = "nsg.sock"
	nsexecNetNSFileName    = "nsexec-netns"
)

func init() {
	reexec.Register(nsexecMonitorCommand, nsexecMonitorMain)
}

type nsexecMonitorConfig struct {
	ContainerID     string   `json:"containerID"`
	BundlePath      string   `json:"bundlePath"`
	RunDir          string   `json:"runDir"`
	PidFile         string   `json:"pidFile"`
	ConmonPidFile   string   `json:"conmonPidFile,omitempty"`
	ExitFile        string   `json:"exitFile"`
	PersistExitFile string   `json:"persistExitFile"`
	LogPath         string   `json:"logPath,omitempty"`
	LogDriver       string   `json:"logDriver,omitempty"`
	ExitCommand     []string `json:"exitCommand,omitempty"`
	SyncFD          int      `json:"syncFD"`
}

type nsexecControlRequest struct {
	Action string `json:"action"`
	Signal int    `json:"signal,omitempty"`
	All    bool   `json:"all,omitempty"`
}

type nsexecControlResponse struct {
	PID   int    `json:"pid,omitempty"`
	Error string `json:"error,omitempty"`
}

func nsexecMonitorMain() {
	if len(os.Args) != 2 {
		_, _ = fmt.Fprintln(os.Stderr, "usage: nsexec-monitor <config-path>")
		os.Exit(nsexecMonitorExitError)
	}
	if err := runNsexecMonitor(os.Args[1]); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(nsexecMonitorExitError)
	}
	os.Exit(0)
}

func writeSyncMessage(syncFile *os.File, pid int, errMsg string) {
	if syncFile == nil {
		return
	}
	payload := struct {
		Data    int    `json:"data"`
		Message string `json:"message,omitempty"`
	}{
		Data:    pid,
		Message: errMsg,
	}
	if b, err := stdjson.Marshal(payload); err == nil {
		_, _ = syncFile.Write(append(b, '\n'))
	}
}

func runNsexecMonitor(cfgPath string) error {
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		return fmt.Errorf("reading monitor config: %w", err)
	}
	var cfg nsexecMonitorConfig
	if err := stdjson.Unmarshal(rawCfg, &cfg); err != nil {
		return fmt.Errorf("parsing monitor config: %w", err)
	}

	var syncFile *os.File
	if cfg.SyncFD >= 0 {
		syncFile = os.NewFile(uintptr(cfg.SyncFD), "nsexec-sync")
		defer syncFile.Close()
	}

	failInit := func(err error) error {
		writeSyncMessage(syncFile, -1, err.Error())
		return err
	}

	rawSpec, err := os.ReadFile(filepath.Join(cfg.BundlePath, "config.json"))
	if err != nil {
		return failInit(fmt.Errorf("reading OCI config.json: %w", err))
	}
	var ociSpec spec.Spec
	if err := stdjson.Unmarshal(rawSpec, &ociSpec); err != nil {
		return failInit(fmt.Errorf("parsing OCI config.json: %w", err))
	}
	if ociSpec.Root == nil || ociSpec.Root.Path == "" {
		return failInit(errors.New("OCI spec missing root.path"))
	}

	ul, err := nsexec.Open(nsexec.Autokill)
	if err != nil {
		return failInit(fmt.Errorf("nsexec_open: %w", err))
	}
	defer ul.Close()

	if err := configureNsexecUserNS(ul, &ociSpec); err != nil {
		return failInit(err)
	}

	netNSFile, hasPrivateUTS, err := configureNsexecNamespaces(ul, &ociSpec)
	if err != nil {
		return failInit(err)
	}
	if netNSFile != nil {
		defer netNSFile.Close()
		netNSLink := fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), int(netNSFile.Fd()))
		if err := os.WriteFile(filepath.Join(cfg.RunDir, nsexecNetNSFileName), []byte(netNSLink), 0o600); err != nil {
			return failInit(fmt.Errorf("writing nsexec netns path: %w", err))
		}
		defer os.Remove(filepath.Join(cfg.RunDir, nsexecNetNSFileName))
	}

	if err := populateNsexecMounts(ul, &ociSpec); err != nil {
		return failInit(err)
	}

	if ociSpec.Process == nil || len(ociSpec.Process.Args) == 0 {
		return failInit(errors.New("OCI spec has no process args"))
	}
	execPath, err := resolveExecInRootfs(ociSpec.Root.Path, ociSpec.Process.Args, ociSpec.Process.Env, ociSpec.Process.Cwd)
	if err != nil {
		return failInit(err)
	}

	listener, cleanupSock, err := listenControlSocket(cfg.RunDir)
	if err != nil {
		return failInit(fmt.Errorf("creating nsexec control socket: %w", err))
	}
	defer cleanupSock()

	if cfg.ConmonPidFile != "" {
		if err := os.WriteFile(cfg.ConmonPidFile, []byte(strconv.Itoa(os.Getpid())), 0o644); err != nil {
			return failInit(fmt.Errorf("writing conmon pidfile: %w", err))
		}
	}

	// Signal CreateContainer that the nsexec namespaces and mount tree are
	// ready; PID 1 is spawned only when StartContainer is invoked.
	writeSyncMessage(syncFile, 0, "")
	if syncFile != nil {
		_ = syncFile.Close()
		syncFile = nil
	}

	return serveNsexecMonitor(&cfg, &ociSpec, execPath, ul, hasPrivateUTS, listener)
}

func listenControlSocket(runDir string) (*net.UnixListener, func(), error) {
	sockPath := filepath.Join(runDir, nsexecControlSockName)
	_ = os.Remove(sockPath)

	dirFD, err := unix.Open(runDir, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	defer unix.Close(dirFD)

	addr := &net.UnixAddr{
		Name: fmt.Sprintf("/proc/self/fd/%d/%s", dirFD, nsexecControlSockName),
		Net:  "unix",
	}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}
	return ln, cleanup, nil
}

func dialNsexecControl(runDir string, req nsexecControlRequest) (nsexecControlResponse, error) {
	dirFD, err := unix.Open(runDir, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return nsexecControlResponse{}, err
	}
	defer unix.Close(dirFD)

	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{
		Name: fmt.Sprintf("/proc/self/fd/%d/%s", dirFD, nsexecControlSockName),
		Net:  "unix",
	})
	if err != nil {
		return nsexecControlResponse{}, err
	}
	defer conn.Close()

	if err := stdjson.NewEncoder(conn).Encode(req); err != nil {
		return nsexecControlResponse{}, err
	}
	var resp nsexecControlResponse
	if err := stdjson.NewDecoder(conn).Decode(&resp); err != nil {
		return nsexecControlResponse{}, err
	}
	if resp.Error != "" {
		return resp, errors.New(resp.Error)
	}
	return resp, nil
}

func parseProcIDMap(path string) ([]nsexec.IDMapExtent, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var extents []nsexec.IDMapExtent
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 3 {
			return nil, fmt.Errorf("invalid idmap entry in %s", path)
		}
		first, err := strconv.ParseUint(fields[0], 10, 32)
		if err != nil {
			return nil, err
		}
		lower, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil {
			return nil, err
		}
		count, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil {
			return nil, err
		}
		if count == 4294967295 {
			extents = append(extents,
				nsexec.IDMapExtent{First: 0, LowerFirst: 0, Count: 1},
				nsexec.IDMapExtent{First: 1, LowerFirst: 1, Count: 4294967294},
			)
			continue
		}
		extents = append(extents, nsexec.IDMapExtent{
			First:      uint32(first),
			LowerFirst: uint32(lower),
			Count:      uint32(count),
		})
	}
	if len(extents) == 0 {
		return nil, fmt.Errorf("empty idmap in %s", path)
	}
	return extents, nil
}

func configureNsexecUserNS(ul *nsexec.Handle, ociSpec *spec.Spec) error {
	usernsFile, err := ul.GetNSFD(unix.CLONE_NEWUSER)
	if err != nil {
		return fmt.Errorf("NSEXEC_GET_NSFD(CLONE_NEWUSER): %w", err)
	}
	defer usernsFile.Close()

	var uidExtents, gidExtents []nsexec.IDMapExtent
	if ociSpec.Linux != nil && len(ociSpec.Linux.UIDMappings) > 0 && len(ociSpec.Linux.GIDMappings) > 0 {
		uidExtents = make([]nsexec.IDMapExtent, 0, len(ociSpec.Linux.UIDMappings))
		for _, m := range ociSpec.Linux.UIDMappings {
			uidExtents = append(uidExtents, nsexec.IDMapExtent{
				First:      m.ContainerID,
				LowerFirst: m.HostID,
				Count:      m.Size,
			})
		}
		gidExtents = make([]nsexec.IDMapExtent, 0, len(ociSpec.Linux.GIDMappings))
		for _, m := range ociSpec.Linux.GIDMappings {
			gidExtents = append(gidExtents, nsexec.IDMapExtent{
				First:      m.ContainerID,
				LowerFirst: m.HostID,
				Count:      m.Size,
			})
		}
	} else if os.Geteuid() == 0 {
		uidExtents, err = parseProcIDMap("/proc/self/uid_map")
		if err != nil {
			return err
		}
		gidExtents, err = parseProcIDMap("/proc/self/gid_map")
		if err != nil {
			return err
		}
	} else {
		uidExtents = []nsexec.IDMapExtent{{First: 0, LowerFirst: uint32(os.Geteuid()), Count: 1}}
		gidExtents = []nsexec.IDMapExtent{{First: 0, LowerFirst: uint32(os.Getegid()), Count: 1}}
	}

	var flags uint32
	if sg, err := os.ReadFile("/proc/self/setgroups"); err == nil && strings.TrimSpace(string(sg)) == "allow" {
		flags = nsexec.SetgroupsAllowed
	}
	err = nsexec.SetUsernsIDMap(int(usernsFile.Fd()), uidExtents, gidExtents, nil, flags)
	if errors.Is(err, unix.EPERM) && flags != 0 {
		err = nsexec.SetUsernsIDMap(int(usernsFile.Fd()), uidExtents, gidExtents, nil, 0)
	}
	if err != nil {
		return fmt.Errorf("userns_set_idmap: %w", err)
	}
	return nil
}

func configureNsexecNamespaces(ul *nsexec.Handle, ociSpec *spec.Spec) (*os.File, bool, error) {
	type shareableNS struct {
		specType spec.LinuxNamespaceType
		procName string
		optional bool
	}
	shareable := []shareableNS{
		{specType: spec.IPCNamespace, procName: "ipc"},
		{specType: spec.UTSNamespace, procName: "uts"},
		{specType: spec.NetworkNamespace, procName: "net"},
		{specType: spec.CgroupNamespace, procName: "cgroup"},
		{specType: spec.TimeNamespace, procName: "time", optional: true},
	}

	configured := make(map[spec.LinuxNamespaceType]string)
	if ociSpec.Linux != nil {
		for _, ns := range ociSpec.Linux.Namespaces {
			configured[ns.Type] = ns.Path
		}
	}

	for _, item := range shareable {
		nsPath, inSpec := configured[item.specType]
		if inSpec && nsPath == "" {
			continue
		}
		target := nsPath
		if !inSpec {
			target = "/proc/self/ns/" + item.procName
		}
		if err := ul.ShareNamespacePath(target); err != nil {
			if item.optional && (errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL)) {
				continue
			}
			return nil, false, fmt.Errorf("sharing %s namespace (%s): %w", item.procName, target, err)
		}
	}

	var netNSFile *os.File
	if netPath, inSpec := configured[spec.NetworkNamespace]; inSpec && netPath == "" {
		var err error
		netNSFile, err = ul.GetNSFD(unix.CLONE_NEWNET)
		if err != nil {
			return nil, false, fmt.Errorf("NSEXEC_GET_NSFD(CLONE_NEWNET): %w", err)
		}
	}

	utsPath, hasUTS := configured[spec.UTSNamespace]
	hasPrivateUTS := hasUTS && utsPath == ""
	return netNSFile, hasPrivateUTS, nil
}

func parseNsexecMountOptions(fstype string, options []string) (uint32, map[string]string, []string) {
	var attrFlags uint32
	strOpts := make(map[string]string)
	var flagOpts []string

	for _, opt := range options {
		switch opt {
		case "ro", "rdonly":
			attrFlags |= unix.MOUNT_ATTR_RDONLY
		case "nosuid":
			attrFlags |= unix.MOUNT_ATTR_NOSUID
		case "nodev":
			attrFlags |= unix.MOUNT_ATTR_NODEV
		case "noexec":
			attrFlags |= unix.MOUNT_ATTR_NOEXEC
		case "noatime":
			attrFlags |= unix.MOUNT_ATTR_NOATIME
		case "strictatime":
			attrFlags |= unix.MOUNT_ATTR_STRICTATIME
		case "nodiratime":
			attrFlags |= unix.MOUNT_ATTR_NODIRATIME
		default:
			k, v, hasVal := strings.Cut(opt, "=")
			switch fstype {
			case define.TypeTmpfs:
				if hasVal {
					switch k {
					case "mode", "size", "uid", "gid", "nr_blocks", "nr_inodes", "mpol", "huge":
						strOpts[k] = v
					}
				} else if opt == "noswap" || opt == "inode32" || opt == "inode64" {
					flagOpts = append(flagOpts, opt)
				}
			case define.TypeDevpts:
				if hasVal {
					switch k {
					case "uid", "gid", "mode", "ptmxmode", "max":
						strOpts[k] = v
					}
				} else if opt == "newinstance" {
					flagOpts = append(flagOpts, opt)
				}
			case "proc":
				if hasVal && (k == "gid" || k == "hidepid" || k == "subset") {
					strOpts[k] = v
				}
			}
		}
	}
	return attrFlags, strOpts, flagOpts
}

func ensureMountTargetInRootfs(rootPath string, m spec.Mount) error {
	target, err := securejoin.SecureJoin(rootPath, m.Destination)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(target); err == nil {
		return nil
	}

	isFile := false
	if m.Type == define.TypeBind || m.Type == "rbind" {
		if st, err := os.Stat(m.Source); err == nil && !st.IsDir() {
			isFile = true
		}
	}
	if isFile {
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		return f.Close()
	}
	return os.MkdirAll(target, 0o755)
}

func populateDevTreeFD(devFD int) error {
	for _, dir := range []struct {
		name string
		mode uint32
	}{
		{"pts", 0o755},
		{"shm", 0o1777},
		{"mqueue", 0o1777},
	} {
		if err := unix.Mkdirat(devFD, dir.name, dir.mode); err != nil && !errors.Is(err, unix.EEXIST) {
			return err
		}
	}

	for _, link := range []struct {
		oldname string
		newname string
	}{
		{"/proc/self/fd", "fd"},
		{"/proc/self/fd/0", "stdin"},
		{"/proc/self/fd/1", "stdout"},
		{"/proc/self/fd/2", "stderr"},
		{"pts/ptmx", "ptmx"},
	} {
		if err := unix.Symlinkat(link.oldname, devFD, link.newname); err != nil && !errors.Is(err, unix.EEXIST) {
			return err
		}
	}

	for _, node := range []string{"null", "zero", "full", "random", "urandom", "tty"} {
		fd, err := unix.Openat(devFD, node, unix.O_CREAT|unix.O_WRONLY|unix.O_CLOEXEC, 0o666)
		if err != nil {
			return err
		}
		_ = unix.Close(fd)
	}
	return nil
}

func attachBindMount(mntnsFD int, srcPath, toPath string, attrFlags uint32) error {
	if attrFlags != 0 {
		treeFD, err := unix.OpenTree(unix.AT_FDCWD, srcPath, uint(unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC|unix.AT_RECURSIVE))
		if err == nil {
			defer unix.Close(treeFD)
			if err := unix.MountSetattr(treeFD, "", unix.AT_EMPTY_PATH|unix.AT_RECURSIVE, &unix.MountAttr{
				Attr_set: uint64(attrFlags),
			}); err == nil {
				if err := nsexec.AttachMount(mntnsFD, treeFD, "", toPath, unix.MOVE_MOUNT_F_EMPTY_PATH); err == nil {
					return nil
				}
			}
		}
	}
	return nsexec.CloneMount(mntnsFD, unix.AT_FDCWD, srcPath, toPath)
}

func populateNsexecMounts(ul *nsexec.Handle, ociSpec *spec.Spec) error {
	rootPath := ociSpec.Root.Path
	for _, m := range ociSpec.Mounts {
		if strings.HasPrefix(filepath.Clean(m.Destination), "/dev/") {
			continue
		}
		if err := ensureMountTargetInRootfs(rootPath, m); err != nil {
			return fmt.Errorf("preparing mount target %s: %w", m.Destination, err)
		}
	}

	mntnsFile, err := ul.GetNSFD(unix.CLONE_NEWNS)
	if err != nil {
		return fmt.Errorf("NSEXEC_GET_NSFD(CLONE_NEWNS): %w", err)
	}
	defer mntnsFile.Close()
	mntnsFD := int(mntnsFile.Fd())

	var rootAttrs uint32
	if ociSpec.Root.Readonly {
		rootAttrs = unix.MOUNT_ATTR_RDONLY
	}
	if err := attachBindMount(mntnsFD, rootPath, "/", rootAttrs); err != nil {
		return fmt.Errorf("attaching rootfs %s: %w", rootPath, err)
	}

	hasDevMount := false
	for _, m := range ociSpec.Mounts {
		cleanDest := filepath.Clean(m.Destination)
		relDest := strings.TrimPrefix(cleanDest, "/")
		if relDest == "" {
			continue
		}
		attrFlags, strOpts, flagOpts := parseNsexecMountOptions(m.Type, m.Options)

		switch m.Type {
		case "proc", define.TypeTmpfs, "ramfs", define.TypeDevpts, "mqueue":
			mntFile, err := ul.MountFS(m.Type, strOpts, flagOpts, attrFlags)
			if err != nil {
				return fmt.Errorf("mounting %s at %s: %w", m.Type, cleanDest, err)
			}
			if cleanDest == "/dev" && (m.Type == define.TypeTmpfs || m.Type == "ramfs") {
				if err := populateDevTreeFD(int(mntFile.Fd())); err != nil {
					_ = mntFile.Close()
					return fmt.Errorf("populating /dev tmpfs: %w", err)
				}
				hasDevMount = true
			}
			attachErr := nsexec.AttachMount(mntnsFD, int(mntFile.Fd()), "", relDest, unix.MOVE_MOUNT_F_EMPTY_PATH)
			_ = mntFile.Close()
			if attachErr != nil {
				return fmt.Errorf("attaching %s at %s: %w", m.Type, cleanDest, attachErr)
			}
			if cleanDest == "/dev" && hasDevMount {
				for _, node := range []string{"null", "zero", "full", "random", "urandom", "tty"} {
					hostDev := "/dev/" + node
					if _, statErr := os.Stat(hostDev); statErr == nil {
						_ = attachBindMount(mntnsFD, hostDev, "dev/"+node, unix.MOUNT_ATTR_NOSUID|unix.MOUNT_ATTR_NOEXEC)
					}
				}
			}

		case define.TypeBind, "rbind":
			if err := attachBindMount(mntnsFD, m.Source, relDest, attrFlags); err != nil {
				return fmt.Errorf("attaching bind mount %s -> %s: %w", m.Source, cleanDest, err)
			}

		case "sysfs":
			if _, statErr := os.Stat("/sys"); statErr == nil {
				if err := attachBindMount(mntnsFD, "/sys", relDest, attrFlags|unix.MOUNT_ATTR_RDONLY); err != nil {
					return fmt.Errorf("attaching /sys fallback at %s: %w", cleanDest, err)
				}
			}

		case "cgroup", "cgroup2":
			if _, statErr := os.Stat("/sys/fs/cgroup"); statErr == nil {
				_ = attachBindMount(mntnsFD, "/sys/fs/cgroup", relDest, attrFlags)
			}
		}
	}

	return nil
}

// checkExecutable mirrors the executable checks that runc and crun perform at
// create time, reporting cmd rather than the host path of the rootfs.
func checkExecutable(cmd, hostPath string) error {
	st, err := os.Stat(hostPath)
	if err != nil {
		if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
			pathErr.Path = cmd
		}
		return fmt.Errorf("exec: %q: %w", cmd, err)
	}
	if st.IsDir() {
		return fmt.Errorf("exec: %q: %w", cmd, unix.EISDIR)
	}
	if st.Mode()&0o111 == 0 {
		return fmt.Errorf("exec: %q: %w", cmd, unix.EACCES)
	}
	return nil
}

func resolveExecInRootfs(rootPath string, args []string, env []string, cwd string) (string, error) {
	if len(args) == 0 || args[0] == "" {
		return "", errors.New("empty container command")
	}
	cmd := args[0]
	rootPrefix := strings.TrimSuffix(rootPath, "/")
	if strings.ContainsRune(cmd, '/') {
		path := cmd
		if !filepath.IsAbs(path) {
			if cwd == "" {
				cwd = "/"
			}
			path = filepath.Join(cwd, path)
		}
		resolved, err := securejoin.SecureJoin(rootPath, path)
		if err != nil {
			return "", err
		}
		if err := checkExecutable(cmd, resolved); err != nil {
			return "", err
		}
		rel := strings.TrimPrefix(resolved, rootPrefix)
		if rel == "" {
			rel = "/"
		}
		return rel, nil
	}

	pathVal := "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, "PATH="); ok && v != "" {
			pathVal = v
			break
		}
	}
	for dir := range strings.SplitSeq(pathVal, ":") {
		if dir == "" {
			continue
		}
		hostCandidate, err := securejoin.SecureJoin(rootPath, filepath.Join(dir, cmd))
		if err != nil {
			continue
		}
		if checkExecutable(cmd, hostCandidate) == nil {
			if rel := strings.TrimPrefix(hostCandidate, rootPrefix); rel != "" {
				return rel, nil
			}
		}
	}
	return "", fmt.Errorf("exec: %q: executable file not found in $PATH", cmd)
}

func streamK8sLogs(r io.Reader, streamName string, logFile *os.File, mu *sync.Mutex) {
	reader := bufio.NewReaderSize(r, 8192)
	for {
		line, isPrefix, err := reader.ReadLine()
		if len(line) > 0 || err == nil {
			tag := "F"
			if isPrefix {
				tag = "P"
			}
			ts := time.Now().Format(time.RFC3339Nano)
			mu.Lock()
			_, _ = fmt.Fprintf(logFile, "%s %s %s %s\n", ts, streamName, tag, line)
			mu.Unlock()
		}
		if err != nil {
			return
		}
	}
}

func writeContainerExitFiles(cfg *nsexecMonitorConfig, status int) {
	statusBytes := []byte(strconv.Itoa(status))
	if cfg.ExitFile != "" {
		_ = os.MkdirAll(filepath.Dir(cfg.ExitFile), 0o750)
		_ = os.WriteFile(cfg.ExitFile, statusBytes, 0o644)
	}
	if cfg.PersistExitFile != "" {
		_ = os.MkdirAll(filepath.Dir(cfg.PersistExitFile), 0o750)
		_ = os.WriteFile(cfg.PersistExitFile, statusBytes, 0o644)
	}
}

func runContainerExitCommand(cfg *nsexecMonitorConfig) {
	if len(cfg.ExitCommand) > 0 {
		cmd := exec.Command(cfg.ExitCommand[0], cfg.ExitCommand[1:]...)
		_ = cmd.Run()
	}
}

func serveNsexecMonitor(cfg *nsexecMonitorConfig, ociSpec *spec.Spec, execPath string, ul *nsexec.Handle, hasPrivateUTS bool, ln *net.UnixListener) error {
	var (
		mu      sync.Mutex
		started bool
		initPID int
		doneCh  = make(chan struct{})
	)

	// containerExited records the exit of the container process and shuts
	// the monitor down, so that waiters observe the exit.
	containerExited := func(exitCode int) {
		writeContainerExitFiles(cfg, exitCode)
		runContainerExitCommand(cfg)
		close(doneCh)
		_ = ln.Close()
	}

	startContainerProcess := func() (int, error) {
		mu.Lock()
		defer mu.Unlock()
		if started {
			return initPID, nil
		}

		stdoutFD := -1
		stderrFD := -1
		var (
			stdoutR, stdoutW *os.File
			stderrR, stderrW *os.File
			logFile          *os.File
			logWG            sync.WaitGroup
			logMu            sync.Mutex
		)

		if cfg.LogDriver != define.NoLogging && cfg.LogPath != "" {
			if err := os.MkdirAll(filepath.Dir(cfg.LogPath), 0o750); err == nil {
				lf, err := os.OpenFile(cfg.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
				if err == nil {
					logFile = lf
					stdoutR, stdoutW, err = os.Pipe()
					if err == nil {
						stderrR, stderrW, err = os.Pipe()
					}
					if err == nil {
						stdoutFD = int(stdoutW.Fd())
						stderrFD = int(stderrW.Fd())
					} else {
						if stdoutR != nil {
							_ = stdoutR.Close()
							_ = stdoutW.Close()
						}
						_ = logFile.Close()
						logFile = nil
					}
				}
			}
		}

		hostname := ""
		if hasPrivateUTS {
			hostname = ociSpec.Hostname
		}

		spawnSpec := &nsexec.SpawnSpec{
			Path:            execPath,
			Args:            ociSpec.Process.Args,
			Env:             ociSpec.Process.Env,
			Cwd:             ociSpec.Process.Cwd,
			Hostname:        hostname,
			UID:             ociSpec.Process.User.UID,
			GID:             ociSpec.Process.User.GID,
			AdditionalGIDs:  ociSpec.Process.User.AdditionalGids,
			Umask:           ociSpec.Process.User.Umask,
			NoNewPrivileges: ociSpec.Process.NoNewPrivileges,
			CgroupFD:        -1,
			StdinFD:         -1,
			StdoutFD:        stdoutFD,
			StderrFD:        stderrFD,
		}

		pid, err := ul.Spawn(spawnSpec)
		if stdoutW != nil {
			_ = stdoutW.Close()
		}
		if stderrW != nil {
			_ = stderrW.Close()
		}
		if err != nil {
			if stdoutR != nil {
				_ = stdoutR.Close()
			}
			if stderrR != nil {
				_ = stderrR.Close()
			}
			if logFile != nil {
				streamK8sLogs(strings.NewReader(fmt.Sprintf("exec: %q: %v\n", execPath, err)), "stderr", logFile, &logMu)
				_ = logFile.Close()
			}
			// The executable was validated at create time, so a failing
			// execve() is an exit of the started container process, as it
			// is with the OCI runtimes.
			started = true
			go containerExited(define.ExitCode(err))
			return 0, nil
		}

		if logFile != nil {
			logWG.Add(2)
			go func() {
				defer logWG.Done()
				defer stdoutR.Close()
				streamK8sLogs(stdoutR, "stdout", logFile, &logMu)
			}()
			go func() {
				defer logWG.Done()
				defer stderrR.Close()
				streamK8sLogs(stderrR, "stderr", logFile, &logMu)
			}()
		}

		if cfg.PidFile != "" {
			if err := os.WriteFile(cfg.PidFile, []byte(strconv.Itoa(pid)), 0o644); err != nil {
				_ = ul.SendSignal(unix.SIGKILL)
				return -1, fmt.Errorf("writing container pidfile: %w", err)
			}
		}

		started = true
		initPID = pid

		go func() {
			waitRes, waitErr := ul.Wait(0)
			var wstatus unix.WaitStatus
			_, _ = unix.Wait4(pid, &wstatus, 0, nil)
			if logFile != nil {
				logWG.Wait()
				_ = logFile.Close()
			}

			exitCode := 0
			if waitErr == nil {
				exitCode = waitRes.ExitStatus
			} else if wstatus.Exited() {
				exitCode = wstatus.ExitStatus()
			} else if wstatus.Signaled() {
				exitCode = 128 + int(wstatus.Signal())
			}

			containerExited(exitCode)
		}()

		return pid, nil
	}

	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			select {
			case <-doneCh:
				return nil
			default:
				if errors.Is(err, net.ErrClosed) || errors.Is(err, fs.ErrClosed) {
					return nil
				}
				return err
			}
		}

		shouldExit := func(c *net.UnixConn) bool {
			defer c.Close()
			var req nsexecControlRequest
			if err := stdjson.NewDecoder(c).Decode(&req); err != nil {
				_ = stdjson.NewEncoder(c).Encode(nsexecControlResponse{Error: err.Error()})
				return false
			}

			switch req.Action {
			case "start":
				pid, err := startContainerProcess()
				if err != nil {
					_ = stdjson.NewEncoder(c).Encode(nsexecControlResponse{Error: err.Error()})
					return false
				}
				_ = stdjson.NewEncoder(c).Encode(nsexecControlResponse{PID: pid})
				return false

			case "kill":
				sig := unix.Signal(req.Signal)
				mu.Lock()
				pid := initPID
				isStarted := started
				mu.Unlock()

				var killErr error
				if !isStarted {
					killErr = unix.ESRCH
				} else if req.All || pid <= 0 {
					killErr = ul.SendSignal(sig)
				} else {
					killErr = unix.Kill(pid, sig)
				}
				if killErr != nil {
					_ = stdjson.NewEncoder(c).Encode(nsexecControlResponse{Error: killErr.Error()})
				} else {
					_ = stdjson.NewEncoder(c).Encode(nsexecControlResponse{})
				}
				return false

			case "delete":
				_ = ul.SendSignal(unix.SIGKILL)
				_ = stdjson.NewEncoder(c).Encode(nsexecControlResponse{})
				return true

			default:
				_ = stdjson.NewEncoder(c).Encode(nsexecControlResponse{Error: "unknown action: " + req.Action})
				return false
			}
		}(conn)

		if shouldExit {
			_ = ln.Close()
			mu.Lock()
			wasStarted := started
			mu.Unlock()
			if wasStarted {
				<-doneCh
			}
			return nil
		}
	}
}
