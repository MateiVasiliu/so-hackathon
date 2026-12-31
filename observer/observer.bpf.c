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

/*
 * Timeline (-T) and latency alerts (-a). Set by user space before loading;
 * with events_enabled == false none of the code below sends anything.
 */
const volatile bool events_enabled;
const volatile __u64 slow_ns; /* send syscalls that took at least this long */

/* Events lost because the ring buffer was full (read by user space at exit). */
__u64 event_drops;

#define PF_EXITING 0x00000004 /* task->flags: the thread is exiting */

/* Ring buffer carrying struct timeline_event to user space */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22); /* 4 MiB, shrunk by user space if unused */
} events SEC(".maps");

/* When a target thread left the CPU, and whether it was still runnable */
struct offcpu_info {
	__u64 ts;
	__u64 runnable;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32); /* tid */
	__type(value, struct offcpu_info);
} offcpu_start SEC(".maps");

/* Reserve a zeroed event in the ring buffer, or NULL (disabled or full). */
static __always_inline struct timeline_event *event_reserve(__u32 type,
							    __u32 tid)
{
	struct timeline_event *e;

	if (!events_enabled)
		return NULL;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		__sync_fetch_and_add(&event_drops, 1);
		return NULL;
	}
	__builtin_memset(e, 0, sizeof(*e));
	e->type = type;
	e->tid = tid;
	return e;
}

/*
 * Events are submitted with BPF_RB_NO_WAKEUP and user space drains the
 * buffer every 100 ms. Waking the observer for each event would make it take
 * the CPU from the thread it watches: another switch, another event, ...
 */
static __always_inline void event_submit(struct timeline_event *e)
{
	bpf_ringbuf_submit(e, BPF_RB_NO_WAKEUP);
}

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

		/* Slow syscall: a slice on the thread's syscall track */
		if (events_enabled && duration >= slow_ns) {
			struct timeline_event *e =
				event_reserve(EV_SYSCALL, (__u32)pid_tgid);

			if (e) {
				e->ts = start_time_value;
				e->dur = duration;
				e->ret = ctx->ret;
				e->nr = ctx->id;
				bpf_get_current_comm(e->comm, sizeof(e->comm));
				event_submit(e);
			}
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

/* Timeline: the thread ran on this CPU from start to now. */
static __always_inline void emit_oncpu(struct task_struct *task, __u32 tid,
				       __u64 start, __u64 now)
{
	struct timeline_event *e = event_reserve(EV_ONCPU, tid);

	if (!e)
		return;
	e->ts = start;
	e->dur = now - start;
	e->cpu = bpf_get_smp_processor_id();
	bpf_probe_read_kernel_str(e->comm, sizeof(e->comm), task->comm);
	event_submit(e);
}

/* Timeline: remember when and why the thread left the CPU. */
static __always_inline void record_offcpu(struct task_struct *task, __u32 tid,
					  __u64 now, bool involuntary)
{
	struct offcpu_info info = { .ts = now, .runnable = involuntary };

	/* An exiting thread never comes back: don't leave an entry behind. */
	if (!events_enabled || (task->flags & PF_EXITING))
		return;
	bpf_map_update_elem(&offcpu_start, &tid, &info, BPF_ANY);
}

/* Timeline: the thread is back on a CPU; send the off-CPU gap before it. */
static __always_inline void emit_offcpu(struct task_struct *task, __u32 tid,
					__u64 now)
{
	struct offcpu_info *info;
	struct timeline_event *e;

	if (!events_enabled)
		return;
	info = bpf_map_lookup_elem(&offcpu_start, &tid);
	if (!info)
		return;

	e = event_reserve(EV_OFFCPU, tid);
	if (e) {
		e->ts = info->ts;
		e->dur = now - info->ts;
		e->runnable = info->runnable;
		bpf_probe_read_kernel_str(e->comm, sizeof(e->comm), task->comm);
		event_submit(e);
	}
	bpf_map_delete_elem(&offcpu_start, &tid);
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
		if (start)
			emit_oncpu(prev, tid, *start, now);
		bpf_map_delete_elem(&oncpu_start, &tid);
		record_offcpu(prev, tid, now, involuntary);
	}

	/* next is getting the CPU */
	if (next->tgid == target_tgid) {
		tid = next->pid;
		emit_offcpu(next, tid, now);
		bpf_map_update_elem(&oncpu_start, &tid, &now, BPF_ANY);
	}
	return 0;
}