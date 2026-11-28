#ifndef PODMAN_NSEXEC_SPAWN_LINUX_H
#define PODMAN_NSEXEC_SPAWN_LINUX_H

#include <stdint.h>
#include <sys/types.h>

struct nsexec_spawn_params {
	int nsexec_fd;
	int cgroup_fd;
	int stdin_fd;
	int stdout_fd;
	int stderr_fd;
	int no_new_privs;
	int has_umask;
	uint32_t umask_val;
	uid_t uid;
	gid_t gid;
	size_t ngroups;
	const gid_t *groups;
	const char *cwd;
	const char *hostname;
	const char *path;
	char *const *argv;
	char *const *envp;
};

int nsexec_spawn_c(const struct nsexec_spawn_params *params, int *err_out);
int nsexec_wait_c(int nsexec_fd, int options, int *pid_out, int *status_out, int *sig_out, int *err_out);

#endif
