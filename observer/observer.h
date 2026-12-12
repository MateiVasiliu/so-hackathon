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

struct syscall_stats {
	/* Completed syscalls, bucketed by duration. */
	__u64 duration_hist[SYSCALL_HIST_BUCKETS];
	/* Negative return values. */
	__u64 errors;
	/* Exits without a recorded entry. */
	__u64 unmatched_exits;
	/* Entry timestamps that could not be stored. */
	__u64 start_failures;
};

#endif /* OBSERVER_H */
