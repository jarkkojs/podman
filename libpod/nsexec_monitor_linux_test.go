//go:build !remote

package libpod

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.podman.io/podman/v6/libpod/define"
)

func TestResolveExecInRootfs(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "usr/bin"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "usr/bin/tool"), nil, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "usr/bin/data"), nil, 0o644))
	require.NoError(t, os.Symlink("usr/bin", filepath.Join(root, "bin")))

	tests := []struct {
		name     string
		cmd      string
		env      []string
		want     string
		wantErr  string
		exitCode int
	}{
		{name: "absolute", cmd: "/usr/bin/tool", want: "/usr/bin/tool"},
		{name: "symlinked directory", cmd: "/bin/tool", want: "/usr/bin/tool"},
		{name: "relative to cwd", cmd: "bin/tool", want: "/usr/bin/tool"},
		{name: "default PATH", cmd: "tool", want: "/usr/bin/tool"},
		{name: "custom PATH", cmd: "tool", env: []string{"PATH=/nowhere:/bin"}, want: "/usr/bin/tool"},
		{name: "missing", cmd: "/nonexistent", wantErr: `exec: "/nonexistent": stat /nonexistent: no such file or directory`, exitCode: define.ExecErrorCodeNotFound},
		{name: "not in PATH", cmd: "data", wantErr: `exec: "data": executable file not found in $PATH`, exitCode: define.ExecErrorCodeNotFound},
		{name: "directory", cmd: "/usr/bin", wantErr: `exec: "/usr/bin": is a directory`, exitCode: define.ExecErrorCodeCannotInvoke},
		{name: "not executable", cmd: "/usr/bin/data", wantErr: `exec: "/usr/bin/data": permission denied`, exitCode: define.ExecErrorCodeCannotInvoke},
		{name: "empty", cmd: "", wantErr: "empty container command", exitCode: define.ExecErrorCodeCannotInvoke},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveExecInRootfs(root, []string{tc.cmd}, tc.env, "/")
			if tc.wantErr != "" {
				require.EqualError(t, err, tc.wantErr)
				assert.Equal(t, tc.exitCode, define.ExitCode(err))
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}
