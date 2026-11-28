//go:build !remote && linux

package libpod

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	spec "github.com/opencontainers/runtime-spec/specs-go"
	"github.com/sirupsen/logrus"
	"go.podman.io/common/pkg/config"
	"go.podman.io/common/pkg/resize"
	"go.podman.io/podman/v6/libpod/define"
	"go.podman.io/podman/v6/pkg/errorhandling"
	"go.podman.io/podman/v6/pkg/rootless"
	"go.podman.io/podman/v6/pkg/runfd"
	"go.podman.io/podman/v6/pkg/specgenutil"
	"go.podman.io/podman/v6/pkg/util"
	"go.podman.io/podman/v6/version"
	"go.podman.io/storage/pkg/reexec"
	"golang.org/x/sys/unix"
)

const runfdOCIRuntimeName = "runfd"

// RunfdOCIRuntime implements OCIRuntime directly on top of the Linux
// runfd(2) and NS_SET_IDMAP kernel uAPI without an external OCI
// runtime binary or embryonic init process.
type RunfdOCIRuntime struct {
	conmonEnv  []string
	tmpDir     string
	exitsDir   string
	persistDir string
}

func newRunfdOCIRuntime(runtimeCfg *config.Config) (*RunfdOCIRuntime, error) {
	rt := &RunfdOCIRuntime{
		conmonEnv:  runtimeCfg.Engine.ConmonEnvVars.Get(),
		tmpDir:     runtimeCfg.Engine.TmpDir,
		exitsDir:   filepath.Join(runtimeCfg.Engine.TmpDir, "exits"),
		persistDir: filepath.Join(runtimeCfg.Engine.TmpDir, "persist"),
	}
	if err := os.MkdirAll(rt.exitsDir, 0o750); err != nil {
		return nil, fmt.Errorf("creating runfd exit files directory: %w", err)
	}
	if err := os.MkdirAll(rt.persistDir, 0o750); err != nil {
		return nil, fmt.Errorf("creating runfd persist directory: %w", err)
	}
	return rt, nil
}

func registerRunfdOCIRuntime(r *Runtime) {
	if _, exists := r.ociRuntimes[runfdOCIRuntimeName]; exists {
		return
	}
	rt, err := newRunfdOCIRuntime(r.config)
	if err != nil {
		logrus.Debugf("Failed to initialize built-in runfd runtime: %v", err)
		return
	}
	r.ociRuntimes[runfdOCIRuntimeName] = rt
}

func preferRunfdForDefaultInfra(ctr *Container) bool {
	if !runfd.Available() || ctr == nil || ctr.runtime == nil {
		return false
	}
	if _, ok := ctr.runtime.ociRuntimes[runfdOCIRuntimeName]; !ok {
		return false
	}
	if ctr.config == nil || ctr.config.Spec == nil || ctr.config.Spec.Linux == nil {
		return false
	}
	for _, ns := range ctr.config.Spec.Linux.Namespaces {
		if ns.Type == spec.UserNamespace && ns.Path == "" {
			return true
		}
	}
	return false
}

func containerNetNSSourcePath(ctr *Container) string {
	if ctr != nil && ctr.state != nil && ctr.state.RunDir != "" {
		linkFile := filepath.Join(ctr.state.RunDir, runfdNetNSFileName)
		if data, err := os.ReadFile(linkFile); err == nil {
			if p := strings.TrimSpace(string(data)); p != "" {
				return p
			}
		}
	}
	return fmt.Sprintf("/proc/%d/ns/net", ctr.state.PID)
}

func (r *RunfdOCIRuntime) Name() string {
	return runfdOCIRuntimeName
}

func (r *RunfdOCIRuntime) Path() string {
	return reexec.Self()
}

func (r *RunfdOCIRuntime) configureMonitorEnv() ([]string, error) {
	env := os.Environ()
	res := make([]string, 0, len(env)+2)
	for _, v := range env {
		if strings.HasPrefix(v, "NOTIFY_SOCKET=") ||
			strings.HasPrefix(v, "LISTEN_FDS=") ||
			strings.HasPrefix(v, "LISTEN_PID=") ||
			strings.HasPrefix(v, "LISTEN_FDNAMES=") {
			continue
		}
		if strings.HasPrefix(v, "DBUS_SESSION_BUS_ADDRESS=") && !rootless.IsRootless() {
			continue
		}
		res = append(res, v)
	}
	runtimeDir, err := util.GetRootlessRuntimeDir()
	if err != nil {
		return nil, err
	}
	res = append(res,
		"_CONTAINERS_USERNS_CONFIGURED=done",
		"XDG_RUNTIME_DIR="+runtimeDir,
	)
	return res, nil
}

func (r *RunfdOCIRuntime) CreateContainer(ctr *Container, restoreOptions *ContainerCheckpointOptions) (int64, error) {
	if restoreOptions != nil {
		return 0, fmt.Errorf("checkpoint restore is not supported by %s runtime: %w", r.Name(), define.ErrNotImplemented)
	}

	parentSyncPipe, childSyncPipe, err := newPipe()
	if err != nil {
		return 0, fmt.Errorf("creating sync pipe: %w", err)
	}
	defer errorhandling.CloseQuiet(parentSyncPipe)

	if ctr.config.CgroupsMode == cgroupSplit {
		if err := moveToRuntimeCgroup(); err != nil {
			childSyncPipe.Close()
			return 0, err
		}
	}

	pidfile := ctr.config.PidFile
	if pidfile == "" {
		pidfile = filepath.Join(ctr.state.RunDir, "pidfile")
	}

	persistDir := filepath.Join(r.persistDir, ctr.ID())
	if err := os.MkdirAll(persistDir, 0o750); err != nil {
		childSyncPipe.Close()
		return 0, fmt.Errorf("creating persist directory for container %s: %w", ctr.ID(), err)
	}
	exitFile, err := r.ExitFilePath(ctr)
	if err != nil {
		childSyncPipe.Close()
		return 0, err
	}

	exitCommand, err := specgenutil.CreateExitCommandArgs(
		ctr.runtime.storageConfig,
		ctr.runtime.config,
		ctr.runtime.syslog || logrus.IsLevelEnabled(logrus.DebugLevel),
		ctr.AutoRemove(),
		ctr.AutoRemoveImage(),
		false,
	)
	if err != nil {
		childSyncPipe.Close()
		return 0, err
	}
	exitCommand = append(exitCommand, ctr.config.ID)

	monCfg := runfdMonitorConfig{
		ContainerID:     ctr.ID(),
		BundlePath:      ctr.bundlePath(),
		RunDir:          ctr.state.RunDir,
		PidFile:         pidfile,
		ConmonPidFile:   ctr.config.ConmonPidFile,
		ExitFile:        exitFile,
		PersistExitFile: filepath.Join(persistDir, "exit"),
		LogPath:         ctr.LogPath(),
		LogDriver:       ctr.LogDriver(),
		ExitCommand:     exitCommand,
		SyncFD:          3,
	}

	rawCfg, err := json.Marshal(&monCfg)
	if err != nil {
		childSyncPipe.Close()
		return 0, err
	}
	cfgPath := filepath.Join(ctr.state.RunDir, "runfd-monitor.json")
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		childSyncPipe.Close()
		return 0, fmt.Errorf("writing runfd monitor config: %w", err)
	}

	monitorEnv, err := r.configureMonitorEnv()
	if err != nil {
		childSyncPipe.Close()
		return 0, err
	}

	cmd := reexec.Command(runfdMonitorCommand, cfgPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
	cmd.Env = append(slicesClone(r.conmonEnv), monitorEnv...)
	cmd.ExtraFiles = []*os.File{childSyncPipe}

	var filesToClose []*os.File
	if ctr.config.PostConfigureNetNS {
		ports, err := ctr.bindPorts()
		if err != nil {
			childSyncPipe.Close()
			return 0, err
		}
		filesToClose = append(filesToClose, ports...)
		cmd.ExtraFiles = append(cmd.ExtraFiles, ports...)

		if rootless.IsRootless() && len(ctr.config.PortMappings) > 0 &&
			ctr.runtime.config.Network.RootlessPortForwarder == config.RootlessPortForwarderRootlessport {
			ctr.rootlessPortSyncR, ctr.rootlessPortSyncW, err = os.Pipe()
			if err != nil {
				childSyncPipe.Close()
				for _, f := range filesToClose {
					errorhandling.CloseQuiet(f)
				}
				return 0, fmt.Errorf("failed to create rootless port sync pipe: %w", err)
			}
			defer errorhandling.CloseQuiet(ctr.rootlessPortSyncW)
			cmd.ExtraFiles = append(cmd.ExtraFiles, ctr.rootlessPortSyncW)
		}
	} else {
		filesToClose = append(filesToClose, ctr.reservedPorts...)
		cmd.ExtraFiles = append(cmd.ExtraFiles, ctr.reservedPorts...)
		ctr.reservedPorts = nil
		if ctr.rootlessPortSyncW != nil {
			defer errorhandling.CloseQuiet(ctr.rootlessPortSyncW)
			cmd.ExtraFiles = append(cmd.ExtraFiles, ctr.rootlessPortSyncW)
		}
	}

	err = cmd.Start()
	childSyncPipe.Close()
	for _, f := range filesToClose {
		errorhandling.CloseQuiet(f)
	}
	if err != nil {
		return 0, fmt.Errorf("starting runfd monitor: %w", err)
	}

	pids := append([]int{cmd.Process.Pid}, ctr.netHelperPids()...)
	created, cgroupErr := ctr.moveToConmonCgroup(true, pids...)
	if cgroupErr != nil {
		logrus.StandardLogger().Logf(ctr.conmonCgroupLogLevel(), "Failed to move runfd monitor to sandbox cgroup: %v", cgroupErr)
	}
	ctr.conmonCgroupCreated = created

	go func() {
		_ = cmd.Wait()
	}()

	if _, err := readConmonPipeData(r.Name(), parentSyncPipe, ""); err != nil {
		_ = cmd.Process.Kill()
		return 0, err
	}

	ctr.state.PID = 0
	ctr.state.ConmonPID = cmd.Process.Pid
	return 0, nil
}

func slicesClone(src []string) []string {
	if len(src) == 0 {
		return nil
	}
	dst := make([]string, len(src))
	copy(dst, src)
	return dst
}

func (r *RunfdOCIRuntime) StartContainer(ctr *Container) error {
	resp, err := dialRunfdControl(ctr.state.RunDir, runfdControlRequest{
		Action: "start",
	})
	if err != nil {
		return fmt.Errorf("starting runfd container %s: %w", ctr.ID(), err)
	}
	ctr.state.PID = resp.PID
	ctr.state.StartedTime = time.Now()
	return nil
}

func (r *RunfdOCIRuntime) UpdateContainer(_ *Container, _ *spec.LinuxResources) error {
	return fmt.Errorf("resource updates are not supported by %s runtime: %w", r.Name(), define.ErrNotImplemented)
}

func (r *RunfdOCIRuntime) KillContainer(ctr *Container, signal uint, all bool) error {
	_, err := dialRunfdControl(ctr.state.RunDir, runfdControlRequest{
		Action: "kill",
		Signal: int(signal),
		All:    all,
	})
	if err != nil {
		if ctr.state.PID <= 0 || unix.Kill(ctr.state.PID, 0) == unix.ESRCH {
			return fmt.Errorf("sending signal to container %s: %w", ctr.ID(), define.ErrCtrStateInvalid)
		}
		return fmt.Errorf("sending signal to container %s: %w", ctr.ID(), err)
	}
	return nil
}

func (r *RunfdOCIRuntime) StopContainer(ctr *Container, timeout uint, all bool) error {
	if ctr.state.PID == 0 {
		return nil
	}
	if errors.Is(unix.Kill(ctr.state.PID, 0), unix.ESRCH) {
		return nil
	}

	sendSig := func(sig uint) (bool, error) {
		err := r.KillContainer(ctr, sig, all)
		if err != nil {
			if errors.Is(err, define.ErrCtrStateInvalid) {
				return true, nil
			}
			if ctr.state.PID == 0 || unix.Kill(ctr.state.PID, 0) == unix.ESRCH {
				return true, nil
			}
			return false, err
		}
		return false, nil
	}

	if timeout > 0 {
		stopSignal := ctr.config.StopSignal
		if stopSignal == 0 {
			stopSignal = uint(syscall.SIGTERM)
		}
		stopped, err := sendSig(stopSignal)
		if err != nil {
			return err
		}
		if stopped {
			return nil
		}
		if err := waitContainerStop(ctr, time.Duration(util.ConvertTimeout(int(timeout)))*time.Second); err == nil {
			return nil
		}
	}

	stopped, err := sendSig(uint(unix.SIGKILL))
	if err != nil {
		return fmt.Errorf("sending SIGKILL to container %s: %w", ctr.ID(), err)
	}
	if stopped {
		return nil
	}
	return waitContainerStop(ctr, killContainerTimeout)
}

func (r *RunfdOCIRuntime) DeleteContainer(ctr *Container) error {
	_, _ = dialRunfdControl(ctr.state.RunDir, runfdControlRequest{
		Action: "delete",
	})
	_ = os.Remove(filepath.Join(ctr.state.RunDir, runfdControlSockName))
	_ = os.Remove(filepath.Join(ctr.state.RunDir, runfdNetNSFileName))
	_ = os.Remove(filepath.Join(ctr.state.RunDir, "runfd-monitor.json"))
	return nil
}

func (r *RunfdOCIRuntime) PauseContainer(ctr *Container) error {
	return r.KillContainer(ctr, uint(unix.SIGSTOP), true)
}

func (r *RunfdOCIRuntime) UnpauseContainer(ctr *Container) error {
	return r.KillContainer(ctr, uint(unix.SIGCONT), true)
}

func (r *RunfdOCIRuntime) Attach(_ *Container, _ *AttachOptions) error {
	return fmt.Errorf("attach is not supported by %s runtime: %w", r.Name(), define.ErrNotImplemented)
}

func (r *RunfdOCIRuntime) HTTPAttach(_ *Container, _ *http.Request, _ http.ResponseWriter, _ *HTTPAttachStreams, _ *string, _ <-chan bool, _ chan<- bool, _, _ bool) error {
	return fmt.Errorf("HTTP attach is not supported by %s runtime: %w", r.Name(), define.ErrNotImplemented)
}

func (r *RunfdOCIRuntime) AttachResize(_ *Container, _ resize.TerminalSize) error {
	return nil
}

func (r *RunfdOCIRuntime) ExecContainer(_ *Container, _ string, _ *ExecOptions, _ *define.AttachStreams, _ *resize.TerminalSize) (int, chan error, error) {
	return -1, nil, fmt.Errorf("exec is not supported by %s runtime: %w", r.Name(), define.ErrNotImplemented)
}

func (r *RunfdOCIRuntime) ExecContainerHTTP(_ *Container, _ string, _ *ExecOptions, _ *http.Request, _ http.ResponseWriter,
	_ *HTTPAttachStreams, _ <-chan bool, _ chan<- bool, _ <-chan bool, _ *resize.TerminalSize,
) (int, chan error, error) {
	return -1, nil, fmt.Errorf("HTTP exec is not supported by %s runtime: %w", r.Name(), define.ErrNotImplemented)
}

func (r *RunfdOCIRuntime) ExecContainerDetached(_ *Container, _ string, _ *ExecOptions, _ bool) (int, error) {
	return -1, fmt.Errorf("exec is not supported by %s runtime: %w", r.Name(), define.ErrNotImplemented)
}

func (r *RunfdOCIRuntime) ExecAttachResize(_ *Container, _ string, _ resize.TerminalSize) error {
	return nil
}

func (r *RunfdOCIRuntime) ExecStopContainer(_ *Container, _ string, _ uint) error {
	return nil
}

func (r *RunfdOCIRuntime) ExecUpdateStatus(_ *Container, _ string) (bool, error) {
	return false, nil
}

func (r *RunfdOCIRuntime) CheckpointContainer(_ *Container, _ ContainerCheckpointOptions) (int64, error) {
	return 0, fmt.Errorf("checkpointing is not supported by %s runtime: %w", r.Name(), define.ErrNotImplemented)
}

func (r *RunfdOCIRuntime) CheckConmonRunning(ctr *Container) (bool, error) {
	if ctr.state.ConmonPID == 0 {
		return false, nil
	}
	if err := unix.Kill(ctr.state.ConmonPID, 0); err != nil {
		if errors.Is(err, unix.ESRCH) {
			return false, nil
		}
		return false, fmt.Errorf("pinging container %s runfd monitor with signal 0: %w", ctr.ID(), err)
	}
	return true, nil
}

func (r *RunfdOCIRuntime) SupportsCheckpoint() bool {
	return false
}

func (r *RunfdOCIRuntime) SupportsJSONErrors() bool {
	return false
}

func (r *RunfdOCIRuntime) SupportsNoCgroups() bool {
	return true
}

func (r *RunfdOCIRuntime) SupportsKVM() bool {
	return false
}

func (r *RunfdOCIRuntime) AttachSocketPath(ctr *Container) (string, error) {
	if ctr == nil {
		return "", fmt.Errorf("must provide a valid container to get attach socket path: %w", define.ErrInvalidArg)
	}
	return filepath.Join(ctr.bundlePath(), "attach"), nil
}

func (r *RunfdOCIRuntime) ExecAttachSocketPath(ctr *Container, sessionID string) (string, error) {
	if ctr == nil {
		return "", fmt.Errorf("must provide a valid container to get exec attach socket path: %w", define.ErrInvalidArg)
	}
	return filepath.Join(ctr.bundlePath(), sessionID, "attach"), nil
}

func (r *RunfdOCIRuntime) ExitFilePath(ctr *Container) (string, error) {
	if ctr == nil {
		return "", fmt.Errorf("must provide a valid container to get exit file path: %w", define.ErrInvalidArg)
	}
	return filepath.Join(r.exitsDir, ctr.ID()), nil
}

func (r *RunfdOCIRuntime) OOMFilePath(ctr *Container) (string, error) {
	return filepath.Join(r.persistDir, ctr.ID(), "oom"), nil
}

func (r *RunfdOCIRuntime) PersistDirectoryPath(ctr *Container) (string, error) {
	return filepath.Join(r.persistDir, ctr.ID()), nil
}

func (r *RunfdOCIRuntime) RuntimeInfo() (*define.ConmonInfo, *define.OCIRuntimeInfo, error) {
	return r.RuntimeVersionInfo()
}

func (r *RunfdOCIRuntime) RuntimeVersionInfo() (*define.ConmonInfo, *define.OCIRuntimeInfo, error) {
	conmonInfo := &define.ConmonInfo{
		Package: "builtin",
		Path:    reexec.Self(),
		Version: version.Version.String(),
	}
	ociInfo := &define.OCIRuntimeInfo{
		Name:    runfdOCIRuntimeName,
		Path:    reexec.Self(),
		Package: "builtin",
		Version: version.Version.String(),
	}
	return conmonInfo, ociInfo, nil
}

func (r *RunfdOCIRuntime) RuntimeFeatures() string {
	return ""
}
