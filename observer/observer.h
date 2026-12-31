/* Types shared by observer.bpf.c and main.c. */
#ifndef OBSERVER_H
#define OBSERVER_H

/* <10us, <100us, <1ms, <10ms, >=10ms */
#define SYSCALL_HIST_BUCKETS 5

#define MAX_SYSCALL_ENTRIES 500

struct syscall_type_stats {
	// number of calls per syscall type
	__u64 no_of_calls;
	// number of errors
	__u64 errors;
	// total time running (ns)
	__u64 total_time;
	// own histogram of syscall type
	__u64 histogram[SYSCALL_HIST_BUCKETS];
};

/* log2 buckets: bucket b holds duration in [2^b, 2^(b+1)) ns*/
#define LOG2_BUCKETS 40
struct syscall_stats {
	/* Completed syscalls, bucketed by duration. */
	__u64 duration_hist[SYSCALL_HIST_BUCKETS];
	/* Negative return values. */
	__u64 errors;
	/* Exits without a recorded entry. */
	__u64 unmatched_exits;
	/* Entry timestamps that could not be stored. */
	__u64 start_failures;
	/* the running time in CPU */
	__u64 cpu_time_ns;
	/* voluntary switches calling a blocking function*/
	__u64 voluntary_switches;
	/* involuntary switches: thread was preempted while runnable*/
	__u64 involuntary_switches;
	/* the sum of the total duration of all syscalls*/
	__u64 syscall_time_ns;
	/* completed syscalls, bucketed by log2 of duration */
	__u64 log2_hist[LOG2_BUCKETS];
};

/* Timeline (-T) and latency alerts (-a): events sent through a ring buffer. */
enum timeline_event_type {
	EV_ONCPU = 1,	/* the thread ran on a CPU during [ts, ts + dur) */
	EV_OFFCPU = 2,	/* the thread was off CPU during [ts, ts + dur) */
	EV_SYSCALL = 3, /* a syscall that took at least slow_ns */
};

/* One event, 64 bytes. Times are bpf_ktime_get_ns() (CLOCK_MONOTONIC). */
struct timeline_event {
	__u64 ts;	/* start of the interval, ns */
	__u64 dur;	/* length of the interval, ns */
	__s64 ret;	/* EV_SYSCALL: return value */
	__u32 type;	/* enum timeline_event_type */
	__u32 tid;	/* thread the event belongs to */
	__u32 cpu;	/* EV_ONCPU: CPU the thread ran on */
	__u32 nr;	/* EV_SYSCALL: syscall number */
	__u32 runnable; /* EV_OFFCPU: 1 = waited for a CPU, 0 = blocked */
	__u32 pad;
	char comm[16]; /* thread name */
};

#endif /* OBSERVER_H */
