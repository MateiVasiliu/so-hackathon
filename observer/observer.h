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

#endif /* OBSERVER_H */
