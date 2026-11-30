/*
 * mini-ptrace2.c — clone-aware syscall tracer for gitmyabi-guest-agent (Go).
 *
 * v2 fixes vs v1 (per F1.8 root-cause analysis):
 *   - PTRACE_SEIZE every existing TID with PTRACE_O_TRACECLONE|PTRACE_O_TRACESYSGOOD
 *   - PTRACE_EVENT_CLONE handler: GETEVENTMSG -> newtid, SETOPTIONS(newtid),
 *     PTRACE_SYSCALL(newtid) from birth (v1 did PTRACE_CONT -> newborns untraced;
 *     all Go socket I/O runs on clone()d M threads).
 *   - v3 coverage extension: sendmsg(46), recvmsg(47), writev(20) in addition
 *     to read(0)/write(1) — Go netpoller socket I/O may use msg-based syscalls.
 *   - Non-disruptive: no kill signals; signal-delivery stops inject the original
 *     signal (SIGURG preemption etc. must reach the Go runtime or the agent breaks).
 *
 * Build: gcc -O2 -o mptrace2 mini-ptrace2.c
 * Usage: ./mptrace2 <agent_pid> <duration_seconds> <capture_output_path>
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <dirent.h>
#include <fcntl.h>
#include <time.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <sys/uio.h>
#include <sys/types.h>

#define MAX_TIDS 512
#define MAX_DUMP (64UL * 1024UL)          /* per-syscall dump cap */
#define TOTAL_CAP (16UL * 1024UL * 1024UL)/* global capture cap */

static pid_t tids[MAX_TIDS];
static int n_tids = 0;
static volatile sig_atomic_t g_stop = 0;

static void on_alarm(int sig) { (void)sig; g_stop = 1; }

static int tid_registered(pid_t t)
{
    for (int i = 0; i < n_tids; i++) if (tids[i] == t) return 1;
    return 0;
}

static void tid_add(pid_t t)
{
    if (n_tids < MAX_TIDS && !tid_registered(t)) tids[n_tids++] = t;
}

static int mem_fd_for(pid_t t)
{
    char p[64];
    snprintf(p, sizeof(p), "/proc/%d/mem", (int)t);
    return open(p, O_RDONLY);
}

/* Read len bytes at remote addr into out. Returns bytes read or -1. */
static ssize_t remote_read(int mfd, unsigned long addr, void *out, size_t len)
{
    if (len == 0) return 0;
    ssize_t r = pread(mfd, out, len, (off_t)addr);
    return (r < 0) ? -1 : r;
}

struct iov_ent { unsigned long base; unsigned long len; };

/* Collect up to want bytes scattered across an iovec array in the tracee. */
static ssize_t remote_read_iov(int mfd, unsigned long iovp, unsigned long iovlen,
                               unsigned long want, unsigned char *out, size_t outcap)
{
    if (iovlen > 1024) iovlen = 1024;
    struct iov_ent *ents = calloc(iovlen, sizeof(struct iov_ent));
    if (!ents) return -1;
    size_t esz = iovlen * sizeof(struct iov_ent);
    if (remote_read(mfd, iovp, ents, esz) != (ssize_t)esz) { free(ents); return -1; }
    unsigned long remaining = want;
    size_t got = 0;
    for (unsigned long i = 0; i < iovlen && remaining > 0; i++) {
        if (ents[i].base == 0 || ents[i].len == 0) continue;
        unsigned long take = ents[i].len < remaining ? ents[i].len : remaining;
        if (take > outcap - got) take = outcap - got;
        if (take == 0) break;
        ssize_t r = remote_read(mfd, ents[i].base, out + got, take);
        if (r <= 0) break;
        got += (size_t)r;
        remaining -= (unsigned long)r;
    }
    free(ents);
    return (ssize_t)got;
}

/* msghdr (x86_64 glibc/kernel layout): name, namelen, iov*, iovlen, ctrl, ctrllen, flags */
static ssize_t remote_read_msghdr(int mfd, unsigned long msghdrp,
                                  unsigned long want, unsigned char *out, size_t outcap)
{
    unsigned long hdr[7];
    if (remote_read(mfd, msghdrp, hdr, sizeof(hdr)) != (ssize_t)sizeof(hdr)) return -1;
    return remote_read_iov(mfd, hdr[2], hdr[3], want, out, outcap);
}

/* Register a freshly cloned TID: set options, mark traced, start syscall tracing. */
static void adopt_newborn(pid_t newtid, long opts)
{
    if (newtid <= 0) return;
    ptrace(PTRACE_SETOPTIONS, newtid, 0, (void *)opts);
    tid_add(newtid);
    ptrace(PTRACE_SYSCALL, newtid, 0, 0);
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "usage: %s <pid> <seconds> <capture_path>\n", argv[0]);
        return 1;
    }
    pid_t root = (pid_t)atoi(argv[1]);
    int duration = atoi(argv[2]);
    const char *outpath = argv[3];

    long opts = PTRACE_O_TRACECLONE | PTRACE_O_TRACESYSGOOD;

    signal(SIGALRM, on_alarm);
    alarm(duration);

    /* SEIZE every existing TID of the agent process group-of-threads. */
    char taskdir[64];
    snprintf(taskdir, sizeof(taskdir), "/proc/%d/task", (int)root);
    DIR *d = opendir(taskdir);
    if (!d) { perror("opendir task"); return 1; }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        pid_t t = (pid_t)atoi(de->d_name);
        if (ptrace(PTRACE_SEIZE, t, 0, (void *)opts) == 0) tid_add(t);
    }
    closedir(d);
    fprintf(stderr, "[mptrace2] seized %d tids of pid %d\n", n_tids, (int)root);
    if (n_tids == 0) return 1;

    FILE *out = fopen(outpath, "wb");
    if (!out) { perror("fopen capture"); return 1; }
    unsigned long total_captured = 0;

    while (!g_stop) {
        int st;
        pid_t t = waitpid(-1, &st, __WALL);
        if (t < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (WIFEXITED(st) || WIFSIGNALED(st)) continue;
        if (!WIFSTOPPED(st)) { ptrace(PTRACE_CONT, t, 0, 0); continue; }

        int sig = WSTOPSIG(st);
        unsigned int event = (unsigned int)st >> 16;

        if (event == PTRACE_EVENT_CLONE) {
            unsigned long newtid = 0;
            ptrace(PTRACE_GETEVENTMSG, t, 0, &newtid);
            adopt_newborn((pid_t)newtid, opts);
            ptrace(PTRACE_SYSCALL, t, 0, 0);
            continue;
        }
        if (event == PTRACE_EVENT_EXIT) {
            ptrace(PTRACE_DETACH, t, 0, 0);
            continue;
        }
        if (sig == (SIGTRAP | 0x80)) {           /* syscall stop (TRACESYSGOOD) */
            struct user_regs_struct regs;
            if (ptrace(PTRACE_GETREGS, t, 0, &regs) != 0) {
                ptrace(PTRACE_SYSCALL, t, 0, 0);
                continue;
            }
            /* Entry vs exit: entry has rax == -ENOSYS; syscall number in orig_rax. */
            if ((long long)regs.rax == -ENOSYS) {
                /* syscall entry — nothing to record yet */
                ptrace(PTRACE_SYSCALL, t, 0, 0);
                continue;
            }
            /* syscall exit: regs.orig_rax = nr, regs.rax = return value */
            long nr = (long)regs.orig_rax;
            long ret = (long)regs.rax;
            if (ret > 0 && (nr == 0 || nr == 1 || nr == 20 || nr == 46 || nr == 47)) {
                int mfd = mem_fd_for(t);
                if (mfd >= 0) {
                    unsigned long want = (unsigned long)ret;
                    if (want > MAX_DUMP) want = MAX_DUMP;
                    unsigned char *buf = malloc(want ? want : 1);
                    ssize_t got = -1;
                    if (buf) {
                        if (nr == 0 || nr == 1) {
                            /* read/write: rsi = buf */
                            got = remote_read(mfd, regs.rsi, buf, want);
                            if (got > (ssize_t)want) got = (ssize_t)want;
                        } else if (nr == 20) {
                            /* writev: rsi = iov, rdx = iovcnt */
                            got = remote_read_iov(mfd, regs.rsi, regs.rdx, want, buf, want);
                        } else {
                            /* sendmsg/recvmsg: rsi = msghdr* */
                            got = remote_read_msghdr(mfd, regs.rsi, want, buf, want);
                        }
                    }
                    if (got > 0) {
                        fwrite(buf, 1, (size_t)got, out);
                        total_captured += (unsigned long)got;
                        if (total_captured >= TOTAL_CAP) g_stop = 1;
                    }
                    free(buf);
                    close(mfd);
                }
            }
            ptrace(PTRACE_SYSCALL, t, 0, 0);
            continue;
        }
        /* group-stop (job-control) and signal-delivery-stop */
        if (sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU) {
            ptrace(PTRACE_SYSCALL, t, 0, 0);   /* suppress job-control stop */
            continue;
        }
        ptrace(PTRACE_SYSCALL, t, 0, (void *)(long)sig); /* inject original signal */
    }

    /* Detach everything cleanly — agent resumes untraced, build continues. */
    for (int i = 0; i < n_tids; i++) ptrace(PTRACE_DETACH, tids[i], 0, 0);
    fclose(out);
    fprintf(stderr, "[mptrace2] done tids=%d captured=%lu bytes -> %s\n",
            n_tids, total_captured, outpath);
    printf("%lu\n", total_captured);
    return 0;
}
