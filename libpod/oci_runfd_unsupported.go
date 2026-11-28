//go:build !remote && !linux

package libpod

const runfdOCIRuntimeName = "runfd"

func registerRunfdOCIRuntime(_ *Runtime) {}

func preferRunfdForDefaultInfra(_ *Container) bool {
	return false
}
