//go:build !remote && !linux

package libpod

const nsexecOCIRuntimeName = "nsexec"

func registerNsexecOCIRuntime(_ *Runtime) {}

func preferNsexecForDefaultInfra(_ *Container) bool {
	return false
}
