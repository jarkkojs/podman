//go:build linux && cgo

#define _GNU_SOURCE
#include "spawn_linux.h"

#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __NR_clone3
#if defined(__alpha__)
#define __NR_clone3 545
#elif defined(__mips__) && _MIPS_SIM == _MIPS_SIM_ABI32
#define __NR_clone3 4435
#elif defined(__mips__) && _MIPS_SIM == _MIPS_SIM_ABI64
#define __NR_clone3 5435
#elif defined(__mips__) && _MIPS_SIM == _MIPS_SIM_NABI32
#define __NR_clone3 6435
#else
#define __NR_clone3 435
#endif
#endif

#ifndef __NR_close_range
#if defined(__alpha__)
#define __NR_close_range 546
#elif defined(__mips__) && _MIPS_SIM == _MIPS_SIM_ABI32
#define __NR_close_range 4436
#elif defined(__mips__) && _MIPS_SIM == _MIPS_SIM_ABI64
#define __NR_close_range 5436
#elif defined(__mips__) && _MIPS_SIM == _MIPS_SIM_NABI32
#define __NR_close_range 6436
#else
#define __NR_close_range 436
#endif
#endif

#ifndef CLONE_CLEAR_SIGHAND
#define CLONE_CLEAR_SIGHAND 0x100000000ULL
#endif

#ifndef CLONE_INTO_CGROUP
#define CLONE_INTO_CGROUP 0x200000000ULL
#endif

#ifndef CLONE_NNP
#define CLONE_NNP 0x800000000ULL
#endif

#ifndef CLONE_INTO_NSEXEC
#define CLONE_INTO_NSEXEC (1ULL << 38)
#endif

#ifndef P_NSEXEC
#define P_NSEXEC 4
#endif

struct nsexec_clone_args {
	uint64_t flags;
	uint64_t pidfd;
	uint64_t child_tid;
	uint64_t parent_tid;
	uint64_t exit_signal;
	uint64_t stack;
	uint64_t stack_size;
	uint64_t tls;
	uint64_t set_tid;
	uint64_t set_tid_size;
	uint64_t cgroup;
	uint64_t nsexec;
};

static int raw_setgroups(size_t size, const gid_t *list)
{
#ifdef __NR_setgroups32
	return (int)syscall(__NR_setgroups32, size, list);
#else
	return (int)syscall(__NR_setgroups, size, list);
#endif
}

static int raw_setresgid(gid_t rgid, gid_t egid, gid_t sgid)
{
#ifdef __NR_setresgid32
	return (int)syscall(__NR_setresgid32, rgid, egid, sgid);
#else
	return (int)syscall(__NR_setresgid, rgid, egid, sgid);
#endif
}

static int raw_setresuid(uid_t ruid, uid_t euid, uid_t suid)
{
#ifdef __NR_setresuid32
	return (int)syscall(__NR_setresuid32, ruid, euid, suid);
#else
	return (int)syscall(__NR_setresuid, ruid, euid, suid);
#endif
}

static void close_fds_except(int keep_fd)
{
	if (keep_fd > 3)
		(void)syscall(__NR_close_range, 3U, (unsigned int)(keep_fd - 1), 0U);
	if (syscall(__NR_close_range, (unsigned int)(keep_fd + 1), ~0U, 0U) == 0)
		return;

	for (int fd = 3; fd < 4096; fd++) {
		if (fd != keep_fd)
			(void)close(fd);
	}
}

static void child_report_and_exit(int err_fd, int err_num)
{
	ssize_t unused;

	do {
		unused = write(err_fd, &err_num, sizeof(err_num));
	} while (unused < 0 && errno == EINTR);
	_exit(127);
}

int nsexec_spawn_c(const struct nsexec_spawn_params *params, int *err_out)
{
	struct nsexec_clone_args cargs;
	int errpipe[2];
	long pid;

	if (pipe2(errpipe, O_CLOEXEC) < 0) {
		*err_out = errno;
		return -1;
	}

	memset(&cargs, 0, sizeof(cargs));
	cargs.flags = CLONE_INTO_NSEXEC | CLONE_CLEAR_SIGHAND;
	cargs.exit_signal = SIGCHLD;
	cargs.nsexec = (uint64_t)params->nsexec_fd;
	if (params->no_new_privs)
		cargs.flags |= CLONE_NNP;
	if (params->cgroup_fd >= 0) {
		cargs.flags |= CLONE_INTO_CGROUP;
		cargs.cgroup = (uint64_t)params->cgroup_fd;
	}

	pid = syscall(__NR_clone3, &cargs, sizeof(cargs));
	if (pid < 0) {
		*err_out = errno;
		close(errpipe[0]);
		close(errpipe[1]);
		return -1;
	}

	if (pid == 0) {
		int err_fd = errpipe[1];
		int stdio_fds[3];
		sigset_t empty;

		close(errpipe[0]);
		if (err_fd < 3) {
			int dup_err = fcntl(err_fd, F_DUPFD_CLOEXEC, 3);
			if (dup_err < 0)
				child_report_and_exit(err_fd, errno);
			close(err_fd);
			err_fd = dup_err;
		}

		stdio_fds[0] = params->stdin_fd;
		stdio_fds[1] = params->stdout_fd;
		stdio_fds[2] = params->stderr_fd;
		for (int i = 0; i < 3; i++) {
			int dup_fd = fcntl(stdio_fds[i], F_DUPFD_CLOEXEC, 3);
			if (dup_fd < 0)
				child_report_and_exit(err_fd, errno);
			stdio_fds[i] = dup_fd;
		}
		for (int i = 0; i < 3; i++) {
			if (dup2(stdio_fds[i], i) < 0)
				child_report_and_exit(err_fd, errno);
			close(stdio_fds[i]);
		}

		close_fds_except(err_fd);
		(void)setsid();

		if (params->hostname && params->hostname[0] != '\0') {
			if (sethostname(params->hostname, strlen(params->hostname)) < 0)
				child_report_and_exit(err_fd, errno);
		}
		if (params->has_umask)
			umask((mode_t)params->umask_val);
		if (params->cwd && params->cwd[0] != '\0') {
			if (chdir(params->cwd) < 0)
				child_report_and_exit(err_fd, errno);
		}

		if (params->ngroups > 0) {
			if (raw_setgroups(params->ngroups, params->groups) < 0 && errno != EPERM)
				child_report_and_exit(err_fd, errno);
		} else {
			if (raw_setgroups(0, NULL) < 0 && errno != EPERM)
				child_report_and_exit(err_fd, errno);
		}
		if (raw_setresgid(params->gid, params->gid, params->gid) < 0)
			child_report_and_exit(err_fd, errno);
		if (raw_setresuid(params->uid, params->uid, params->uid) < 0)
			child_report_and_exit(err_fd, errno);

		if (params->no_new_privs) {
			if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
				child_report_and_exit(err_fd, errno);
		}

		sigemptyset(&empty);
		(void)sigprocmask(SIG_SETMASK, &empty, NULL);

		execve(params->path, params->argv, params->envp);
		child_report_and_exit(err_fd, errno);
	}

	close(errpipe[1]);

	int child_err = 0;
	ssize_t n;
	do {
		n = read(errpipe[0], &child_err, sizeof(child_err));
	} while (n < 0 && errno == EINTR);
	close(errpipe[0]);

	if (n > 0) {
		int status;
		while (waitpid((pid_t)pid, &status, 0) < 0 && errno == EINTR) {
		}
		*err_out = child_err != 0 ? child_err : EIO;
		return -1;
	}

	*err_out = 0;
	return (int)pid;
}

int nsexec_wait_c(int nsexec_fd, int options, int *pid_out, int *status_out, int *sig_out, int *err_out)
{
	siginfo_t info;
	int r;

	memset(&info, 0, sizeof(info));
	do {
		r = waitid((idtype_t)P_NSEXEC, (id_t)nsexec_fd, &info, WEXITED | options);
	} while (r < 0 && errno == EINTR);

	if (r < 0) {
		*err_out = errno;
		return -1;
	}

	*err_out = 0;
	*pid_out = (int)info.si_pid;
	if (info.si_pid == 0) {
		*status_out = 0;
		*sig_out = 0;
		return 0;
	}
	if (info.si_code == CLD_EXITED) {
		*status_out = info.si_status;
		*sig_out = 0;
	} else {
		*status_out = 128 + info.si_status;
		*sig_out = info.si_status;
	}
	return 0;
}
