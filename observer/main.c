#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <linux/types.h>
#include <bpf/libbpf.h>

#include "observer.h"
#include "observer.skel.h"
#include "syscall_names.h"

#define SAMPLE_INTERVAL_SEC 1
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))

static const char *syscall_name(int nr)
{
        if (nr < 0 || (size_t)nr >= ARRAY_SIZE(syscall_names))
                return NULL;
        return syscall_names[nr];
}

static volatile sig_atomic_t stopping;

static void on_signal(int sign)
{
	(void)sign;
	stopping = 1;
}

static int parse_pid(const char *str, pid_t *pid)
{
	char *end;
	long val;

	errno = 0;
	val = strtol(str, &end, 10);
	if (errno || end == str || *end || val <= 0 || val > INT_MAX)
		return -1;

	*pid = (pid_t)val;
	return 0;
}

static void stats_add(struct syscall_stats *dst,
		      const struct syscall_stats *src)
{
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->duration_hist[b] += src->duration_hist[b];
	for (b = 0; b < LOG2_BUCKETS; b++)
		dst->log2_hist[b] += src->log2_hist[b];

	dst->errors += src->errors;
	dst->unmatched_exits += src->unmatched_exits;
	dst->start_failures += src->start_failures;
	dst->cpu_time_ns += src->cpu_time_ns;
	dst->voluntary_switches += src->voluntary_switches;
	dst->involuntary_switches += src->involuntary_switches;
	dst->syscall_time_ns += src->syscall_time_ns;
}

static void stats_sub(struct syscall_stats *dst,
		      const struct syscall_stats *src)
{
	/* TODO 5: dst -= src, field by field (see stats_add()). */
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->duration_hist[b] -= src->duration_hist[b];
	for (b = 0; b < LOG2_BUCKETS; b++)
		dst->log2_hist[b] -= src->log2_hist[b];

	dst->errors -= src->errors;
	dst->unmatched_exits -= src->unmatched_exits;
	dst->start_failures -= src->start_failures;
	dst->cpu_time_ns -= src->cpu_time_ns;
	dst->voluntary_switches -= src->voluntary_switches;
	dst->involuntary_switches -= src->involuntary_switches;
	dst->syscall_time_ns -= src->syscall_time_ns;
}

static int read_totals(const struct bpf_map *map, struct syscall_stats *percpu,
		       int ncpus, struct syscall_stats *total)
{
	__u32 zero = 0;

	/*
	 * TODO 6: stats is a PERCPU_ARRAY. Read key 0 into percpu (one entry
	 * per CPU) with bpf_map__lookup_elem() and sum all entries into total.
	 */
	int ret_code =
		bpf_map__lookup_elem(map, &zero, sizeof(zero), percpu,
				     ncpus * sizeof(struct syscall_stats), 0);
	if (ret_code < 0) {
		return ret_code;
	}

	memset(total, 0, sizeof(*total));
	for (int i = 0; i < ncpus; i++) {
		stats_add(total, &percpu[i]);
	}

	return 0;
}

static void stats_add_on_type(struct syscall_type_stats *dst,
			      const struct syscall_type_stats *src)
{
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->histogram[b] += src->histogram[b];

	dst->no_of_calls += src->no_of_calls;
	dst->errors += src->errors;
	dst->total_time += src->total_time;
}

static void stats_sub_on_type(struct syscall_type_stats *dst,
			      const struct syscall_type_stats *src)
{
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->histogram[b] -= src->histogram[b];

	dst->no_of_calls -= src->no_of_calls;
	dst->errors -= src->errors;
	dst->total_time -= src->total_time;
}

static int read_totals_per_type(const struct bpf_map *map,
				struct syscall_type_stats *percpu, int ncpus,
				struct syscall_type_stats *total)
{
	//__u32 zero = 0;
	memset(total, 0,
	       MAX_SYSCALL_ENTRIES * sizeof(struct syscall_type_stats));

	for (int i = 0; i < MAX_SYSCALL_ENTRIES; i++) {
		__u32 key = i;
		int ret_code = bpf_map__lookup_elem(
			map, &key, sizeof(key), percpu,
			ncpus * sizeof(struct syscall_type_stats), 0);
		if (ret_code < 0) {
			return ret_code;
		}

		for (int j = 0; j < ncpus; j++) {
			stats_add_on_type(&total[i], &percpu[j]);
		}
	}
	return 0;
}

/* Function that returns the current time in nanoseconds */
static __u64 now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

/* Upper bound (ns) of the log2 bucket */
static __u64 percentile(const __u64 *hist, double p)
{
	__u64 total = 0, sum = 0;
	int b;

	for (b = 0; b < LOG2_BUCKETS; b++)
		total += hist[b]; /* (1) */
	if (!total)
		return 0;

	for (b = 0; b < LOG2_BUCKETS; b++) {
		sum += hist[b];
		if (sum >= p * total) /* (2) */
			return 2ULL << b;
	}
	return 0;
}

/* Upper bound (ns) of the highest non-empty log2 bucket */
static __u64 hist_max(const __u64 *hist)
{
	int b;

	for (b = LOG2_BUCKETS - 1; b >= 0; b--) /* (3) */
		if (hist[b])
			return 2ULL << b;
	return 0;
}

static void print_sample(pid_t pid, const struct syscall_stats *s,
			 const struct syscall_stats *total, __u64 wall_ns)
{
	unsigned long long calls = 0;
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		calls += s->duration_hist[b];

	printf("{\"timestamp\":%lld,\"pid\":%d", (long long)time(NULL), pid);
	printf(",\"syscall_count\":%llu", calls);
	printf(",\"syscall_errors\":%llu", (unsigned long long)s->errors);
	printf(",\"unmatched_exits\":%llu",
	       (unsigned long long)s->unmatched_exits);
	printf(",\"start_failures\":%llu",
	       (unsigned long long)s->start_failures);
	printf(",\"syscall_duration_histogram\":[");
	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		printf("%s%llu", b ? "," : "",
		       (unsigned long long)s->duration_hist[b]);
	printf("]");
	printf(",\"p50_us\":%.1f", percentile(s->log2_hist, 0.5) / 1000.0);
	printf(",\"p99_us\":%.1f", percentile(s->log2_hist, 0.99) / 1000.0);
	printf(",\"max_us\":%.1f", hist_max(s->log2_hist) / 1000.0);
	printf(",\"cpu_time_ms\":%llu",
	       (unsigned long long)(total->cpu_time_ns / 1000000));
	/* wall_ns is the real time that passed */
	printf(",\"cpu_percent\":%.1f",
	       wall_ns ? s->cpu_time_ns * 100.0 / wall_ns : 0.0);
	printf(",\"syscall_time_ms\":%llu",
	       (unsigned long long)(s->syscall_time_ns / 1000000));
	printf(",\"syscall_time_percent\":%.1f",
	       wall_ns ? s->syscall_time_ns * 100.0 / wall_ns : 0.0);
	printf(",\"context_switches\":%llu",
	       (unsigned long long)(s->voluntary_switches +
				    s->involuntary_switches));
	printf(",\"voluntary_switches\":%llu",
	       (unsigned long long)s->voluntary_switches);
	printf(",\"involuntary_switches\":%llu",
	       (unsigned long long)s->involuntary_switches);
}

static void print_syscall_breakdown(const struct syscall_type_stats *types_curr,
				    const struct syscall_type_stats *types_prev)
{
	printf(", \"syscalls\":{");

	int first = 1;
	for (int i = 0; i < MAX_SYSCALL_ENTRIES; i++) {
		struct syscall_type_stats copy = types_curr[i];
		stats_sub_on_type(&copy, &types_prev[i]);
		if (copy.no_of_calls > 0) {
			if (first == 0) {
				printf(",");
			}

			const char *name = syscall_name(i);
			if (name)
                printf("\"%s\":{", name);
            else
                printf("\"%d\":{", i);
			
				printf("\"count\":%llu",
			       (unsigned long long)copy.no_of_calls);
			printf(",\"errors\":%llu",
			       (unsigned long long)copy.errors);
			printf(",\"total_ns\":%llu",
			       (unsigned long long)copy.total_time);
			printf(",\"syscall_duration_histogram\":[");
			for (int b = 0; b < SYSCALL_HIST_BUCKETS; b++)
				printf("%s%llu", b ? "," : "",
				       (unsigned long long)copy.histogram[b]);
			printf("]}");
			first = 0;
		}
	}

	printf("}}\n");
	fflush(stdout);
}

int main(int argc, char **argv)
{
	struct syscall_stats prev = {0}, cur, delta;
	struct syscall_stats *percpu = NULL;
	struct observer_bpf *skel = NULL;
	int ret = 1;
	int ncpus;
	pid_t pid;
	int err;

	struct syscall_type_stats *types_prev = NULL, *types_curr = NULL,
				  *types_percpu = NULL;

	__u64 prev_wall, wall;
	unsigned int interval = SAMPLE_INTERVAL_SEC;
	int opt;
	while ((opt = getopt(argc, argv, "i:")) != -1) {
		switch (opt) {
		case 'i':
			if (atoi(optarg) <= 0)
				goto usage;
			interval = atoi(optarg);
			break;
		default:
			goto usage;
		}
	}
	if (optind != argc - 1 || parse_pid(argv[optind], &pid))
		goto usage;

	ncpus = libbpf_num_possible_cpus();
	if (ncpus <= 0) {
		fprintf(stderr, "Cannot determine CPU count: %s\n",
			strerror(-ncpus));
		return 1;
	}

	percpu = calloc(ncpus, sizeof(*percpu));
	if (!percpu) {
		perror("calloc");
		goto out;
	}

	// prev and cur vars for the breakdown - arrays for types
	types_prev =
		calloc(MAX_SYSCALL_ENTRIES, sizeof(struct syscall_type_stats));
	if (!types_prev) {
		perror("calloc");
		goto out;
	}

	types_curr =
		calloc(MAX_SYSCALL_ENTRIES, sizeof(struct syscall_type_stats));
	if (!types_curr) {
		perror("calloc");
		goto out;
	}

	types_percpu = calloc(ncpus, sizeof(struct syscall_type_stats));
	if (!types_percpu) {
		perror("calloc");
		goto out;
	}

	skel = observer_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF object\n");
		goto out;
	}
	skel->rodata->target_tgid = pid;

	err = observer_bpf__load(skel);
	if (!err)
		err = observer_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to load/attach BPF programs: %s\n",
			strerror(-err));
		goto out;
	}

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	fprintf(stderr, "Watching PID %d; Ctrl-C to stop.\n", pid);
	prev_wall = now_ns();
	while (!stopping) {
		sleep(interval);
		if (stopping)
			break; /* don't emit a partial interval */

		err = read_totals(skel->maps.stats, percpu, ncpus, &cur);
		if (err) {
			fprintf(stderr, "Failed to read stats: %s\n",
				strerror(-err));
			goto out;
		}
		delta = cur;
		stats_sub(&delta, &prev);
		prev = cur;

		err = read_totals_per_type(skel->maps.stats_per_syscall,
					   types_percpu, ncpus, types_curr);
		if (err) {
			fprintf(stderr, "Failed to read stats: %s\n",
				strerror(-err));
			goto out;
		}

		wall = now_ns();
		print_sample(pid, &delta, &cur, wall - prev_wall);
		prev_wall = wall;

		print_syscall_breakdown(types_curr, types_prev);

		memcpy(types_prev, types_curr,
		       MAX_SYSCALL_ENTRIES * sizeof(struct syscall_type_stats));
	}
	ret = 0;

out:
	observer_bpf__destroy(skel);
	free(types_prev);
	free(types_curr);
	free(types_percpu);
	free(percpu);
	return ret;
usage:
	fprintf(stderr, "Usage: %s [-i SEC] PID\n"
			"  -i SEC  sampling interval in seconds (default 1)\n",
		argv[0]);
	return 1;
}
