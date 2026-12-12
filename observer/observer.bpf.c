#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "observer.h"

#define NSEC_PER_USEC 1000ULL
#define NSEC_PER_MSEC 1000000ULL

char LICENSE[] SEC("license") = "Dual BSD/GPL";

const volatile __u32 target_tgid;

/* Syscall entry time per thread */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);   /* pid_tgid */
	__type(value, __u64); /* entry time, ns */
} syscall_start SEC(".maps");

/* The time each thread was last switched in */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);   /* tid */
	__type(value, __u64); /* switch-in time, ns */
} oncpu_start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct syscall_stats);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries,
	       MAX_SYSCALL_ENTRIES); // range for syscall - hundreds on linux for saftey
	__type(key, __u32);	     // syscall_number
	__type(value, struct syscall_type_stats); // syscall stats per type
} stats_per_syscall SEC(".maps");

static __always_inline bool is_target(__u64 pid_tgid)
{
	return (pid_tgid >> 32) == target_tgid;
}

static __always_inline struct syscall_stats *this_cpu_stats(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&stats, &zero);
}

static __always_inline __u32 duration_bucket(__u64 ns)
{
	/* TODO 1: Map ns to a bucket: <10us, <100us, <1ms, <10ms, >=10ms. */
	/* ns is the duration of a syscall */
	if (ns < 10 * NSEC_PER_USEC)
		return 0;
	if (ns < 100 * NSEC_PER_USEC)
		return 1;
	if (ns < NSEC_PER_MSEC)
		return 2;
	if (ns < 10 * NSEC_PER_MSEC)
		return 3;
	return 4;
}

static __always_inline __u32 log2_bucket(__u64 ns)
{
	__u32 b = 0;
	int i;

	for (i = 0; i < 63 && ns > 1; i++) {
		ns >>= 1;
		b++;
	}
	return b < LOG2_BUCKETS ? b : LOG2_BUCKETS - 1;
}

SEC("tracepoint/raw_syscalls/sys_enter")
int on_sys_enter(void *ctx)
{
	/*
	 * TODO 2: If the current thread belongs to target_tgid, store the
	 * entry timestamp (bpf_ktime_get_ns()) in syscall_start, keyed by
	 * pid_tgid. Increment start_failures if the update fails.
	 */
	/* pid_tgid = (TGID << 32) | TID */
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u64 ts;

	if (!is_target(pid_tgid))
		return 0;

	ts = bpf_ktime_get_ns();
	if (bpf_map_update_elem(&syscall_start, &pid_tgid, &ts, BPF_ANY) < 0) {
		struct syscall_stats *s = this_cpu_stats();
		if (s)
			s->start_failures++;
	}
	return 0;
}

SEC("tracepoint/raw_syscalls/sys_exit")
int on_sys_exit(struct trace_event_raw_sys_exit *ctx)
{
	/*
	 * TODO 3: For target threads:
	 *  - look up the entry timestamp; if missing, increment unmatched_exits
	 *  - compute the duration, delete the entry from syscall_start
	 *  - increment the matching duration_hist bucket
	 *  - increment errors if ctx->ret < 0
	 */
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	if (is_target(pid_tgid)) {
		struct syscall_stats *st = this_cpu_stats();
		if (!st) {
			return 0;
		}

		__u64 *start_time =
			bpf_map_lookup_elem(&syscall_start, &pid_tgid);
		if (!start_time) {
			st->unmatched_exits++;
			return 0;
		}
		__u64 start_time_value = *start_time;
		bpf_map_delete_elem(&syscall_start, &pid_tgid);
		__u64 duration = bpf_ktime_get_ns() - start_time_value;

		__u32 idx = duration_bucket(duration);
		st->duration_hist[idx]++;
		st->syscall_time_ns += duration;
		st->log2_hist[log2_bucket(duration)]++;
		if (ctx->ret < 0) {
			st->errors++;
		}

		// breakdown per syscall
		if (ctx->id >= 0 && ctx->id < MAX_SYSCALL_ENTRIES) {
			__u32 syscall_nr = ctx->id;
			struct syscall_type_stats *type_st =
				bpf_map_lookup_elem(&stats_per_syscall,
						    &syscall_nr);
			if (!type_st) {
				return 0;
			}

			type_st->no_of_calls++;
			type_st->total_time += duration;
			if (ctx->ret < 0) {
				type_st->errors++;
			}
			type_st->histogram[idx]++;
		}
	}
	return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int on_thread_exit(void *ctx)
{
	/* TODO 4: Remove the exiting target thread's entry from syscall_start. */
	__u64 pid_tgid = bpf_get_current_pid_tgid();

	if (!is_target(pid_tgid))
		return 0;

	bpf_map_delete_elem(&syscall_start, &pid_tgid);
	return 0;
}

SEC("tp_btf/sched_switch")
int BPF_PROG(on_sched_switch, bool preempt, struct task_struct *prev,
	     struct task_struct *next, unsigned int prev_state)
{
	/* Involuntary = prev still had work to do: preempted in the kernel, or
	 * switched out while still runnable (prev_state == TASK_RUNNING). */
	bool involuntary = preempt || prev_state == 0;

	__u64 now = bpf_ktime_get_ns();
	struct syscall_stats *s;
	__u64 *start;
	__u32 tid;

	/* prev is leaving the CPU */
	if (prev->tgid == target_tgid) {
		tid = prev->pid;
		start = bpf_map_lookup_elem(&oncpu_start, &tid);
		s = this_cpu_stats();
		if (s) {
			if (start)
				s->cpu_time_ns += now - *start;
			if (involuntary)
				s->involuntary_switches++;
			else
				s->voluntary_switches++;
		}
		bpf_map_delete_elem(&oncpu_start, &tid);
	}

	/* next is getting the CPU */
	if (next->tgid == target_tgid) {
		tid = next->pid;
		bpf_map_update_elem(&oncpu_start, &tid, &now, BPF_ANY);
	}
	return 0;
}