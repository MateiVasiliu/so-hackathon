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
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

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

/*
 * Timeline (-T FILE) and latency alerts (-a).
 *
 * The BPF side sends struct timeline_event records through a ring buffer.
 * They are written as a Chrome/Perfetto JSON trace (open it at
 * https://ui.perfetto.dev) and/or printed to stderr when a syscall is slow.
 * Each thread gets two tracks: scheduling (running / runnable / blocked)
 * and its slow syscalls.
 */
#define SYSCALL_TRACK_OFFSET 10000000 /* fake tid of a thread's syscall track */

struct timeline {
	FILE *trace;	  /* JSON trace, or NULL */
	int alerts;	  /* print slow syscalls to stderr */
	pid_t pid;	  /* observed process */
	__u64 base_ns;	  /* time 0 of the trace */
	long nevents;	  /* records written to the trace */
	__u32 named[4096]; /* threads whose tracks already have a name */
	int nnamed;
};

/* Copy a thread name into a JSON string, without quotes or control chars. */
static void json_comm(char *dst, size_t size, const char *comm)
{
	size_t i;

	for (i = 0; i + 1 < size && i < 16 && comm[i]; i++)
		dst[i] = (comm[i] == '"' || comm[i] == '\\' || comm[i] < 32) ?
				 '_' :
				 comm[i];
	dst[i] = '\0';
}

/* Separator before each record of the JSON array. */
static void trace_sep(struct timeline *t)
{
	fputs(t->nevents++ ? ",\n" : "\n", t->trace);
}

static double trace_us(const struct timeline *t, __u64 ns)
{
	return ns > t->base_ns ? (ns - t->base_ns) / 1000.0 : 0.0;
}

/* The first time a thread shows up, name its two tracks and keep them together. */
static void trace_name_thread(struct timeline *t, __u32 tid, const char *comm)
{
	char name[32];
	int i;

	for (i = 0; i < t->nnamed; i++)
		if (t->named[i] == tid)
			return;
	if (t->nnamed == (int)ARRAY_SIZE(t->named))
		return;
	t->named[t->nnamed++] = tid;

	json_comm(name, sizeof(name), comm);
	trace_sep(t);
	fprintf(t->trace,
		"{\"ph\":\"M\",\"pid\":%d,\"tid\":%u,\"name\":\"thread_name\","
		"\"args\":{\"name\":\"%s %u\"}}",
		t->pid, tid, name, tid);
	trace_sep(t);
	fprintf(t->trace,
		"{\"ph\":\"M\",\"pid\":%d,\"tid\":%u,\"name\":\"thread_name\","
		"\"args\":{\"name\":\"%s %u syscalls\"}}",
		t->pid, tid + SYSCALL_TRACK_OFFSET, name, tid);
	trace_sep(t);
	fprintf(t->trace,
		"{\"ph\":\"M\",\"pid\":%d,\"tid\":%u,\"name\":\"thread_sort_index\","
		"\"args\":{\"sort_index\":%u}}",
		t->pid, tid, 2 * tid);
	trace_sep(t);
	fprintf(t->trace,
		"{\"ph\":\"M\",\"pid\":%d,\"tid\":%u,\"name\":\"thread_sort_index\","
		"\"args\":{\"sort_index\":%u}}",
		t->pid, tid + SYSCALL_TRACK_OFFSET, 2 * tid + 1);
}

/* One complete ("X") slice: a coloured bar from ts to ts + dur on a track. */
static void trace_write(struct timeline *t, const struct timeline_event *e)
{
	const char *name;
	char nrbuf[32];

	trace_name_thread(t, e->tid, e->comm);
	trace_sep(t);

	switch (e->type) {
	case EV_ONCPU:
		fprintf(t->trace,
			"{\"ph\":\"X\",\"pid\":%d,\"tid\":%u,\"ts\":%.3f,"
			"\"dur\":%.3f,\"cat\":\"sched\",\"name\":\"running\","
			"\"args\":{\"cpu\":%u}}",
			t->pid, e->tid, trace_us(t, e->ts), e->dur / 1000.0,
			e->cpu);
		break;
	case EV_OFFCPU:
		name = e->runnable ? "runnable (waiting for CPU)" : "blocked";
		fprintf(t->trace,
			"{\"ph\":\"X\",\"pid\":%d,\"tid\":%u,\"ts\":%.3f,"
			"\"dur\":%.3f,\"cat\":\"sched\",\"name\":\"%s\"}",
			t->pid, e->tid, trace_us(t, e->ts), e->dur / 1000.0,
			name);
		break;
	default: /* EV_SYSCALL */
		name = syscall_name(e->nr);
		if (!name) {
			snprintf(nrbuf, sizeof(nrbuf), "syscall_%u", e->nr);
			name = nrbuf;
		}
		fprintf(t->trace,
			"{\"ph\":\"X\",\"pid\":%d,\"tid\":%u,\"ts\":%.3f,"
			"\"dur\":%.3f,\"cat\":\"syscall\",\"name\":\"%s\","
			"\"args\":{\"nr\":%u,\"ret\":%lld}}",
			t->pid, e->tid + SYSCALL_TRACK_OFFSET, trace_us(t, e->ts),
			e->dur / 1000.0, name, e->nr, (long long)e->ret);
		break;
	}
}

/* Called by libbpf for every event taken from the ring buffer. */
static int on_event(void *ctx, void *data, size_t len)
{
	struct timeline *t = ctx;
	const struct timeline_event *e = data;
	const char *name;

	if (len < sizeof(*e))
		return 0;

	if (t->alerts && e->type == EV_SYSCALL) {
		name = syscall_name(e->nr);
		fprintf(stderr, "[slow] tid %u (%.16s): ", e->tid, e->comm);
		if (name)
			fprintf(stderr, "%s", name);
		else
			fprintf(stderr, "syscall %u", e->nr);
		fprintf(stderr, " took %.3f ms, ret %lld\n", e->dur / 1e6,
			(long long)e->ret);
	}
	if (t->trace)
		trace_write(t, e);
	return 0;
}

/*
 * Wait one sampling interval; with a ring buffer, drain it every 100 ms.
 *
 * The BPF side submits with BPF_RB_NO_WAKEUP, so the observer is never woken
 * up by an event. Being woken would make it take the CPU from the thread it
 * watches, causing another context switch, another event, and so on.
 */
static void wait_interval(struct ring_buffer *rb, unsigned int sec)
{
	__u64 deadline = now_ns() + sec * 1000000000ULL;
	__u64 now, left;

	if (!rb) {
		sleep(sec);
		return;
	}
	while (!stopping && (now = now_ns()) < deadline) {
		left = deadline - now;
		usleep(left > 100000000ULL ? 100000 : left / 1000 + 1);
		ring_buffer__consume(rb);
	}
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

	/* Timeline / alerts: see struct timeline above. */
	static struct timeline tl;
	struct ring_buffer *rb = NULL;
	const char *trace_path = NULL;
	unsigned int slow_us = 100;
	int events;

	while ((opt = getopt(argc, argv, "i:T:s:a")) != -1) {
		switch (opt) {
		case 'i':
			if (atoi(optarg) <= 0)
				goto usage;
			interval = atoi(optarg);
			break;
		case 'T':
			trace_path = optarg;
			break;
		case 's':
			if (atoi(optarg) <= 0)
				goto usage;
			slow_us = atoi(optarg);
			break;
		case 'a':
			tl.alerts = 1;
			break;
		default:
			goto usage;
		}
	}
	events = trace_path || tl.alerts;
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
	skel->rodata->events_enabled = events;
	skel->rodata->slow_ns = slow_us * 1000ULL;
	if (!events) /* the ring buffer is unused: keep it at the minimum size */
		bpf_map__set_max_entries(skel->maps.events, getpagesize());

	if (trace_path) {
		tl.trace = fopen(trace_path, "w");
		if (!tl.trace) {
			perror(trace_path);
			goto out;
		}
		fputs("[", tl.trace); /* JSON array of trace records */
		trace_sep(&tl);
		fprintf(tl.trace,
			"{\"ph\":\"M\",\"pid\":%d,\"name\":\"process_name\","
			"\"args\":{\"name\":\"observed PID %d\"}}",
			pid, pid);
	}
	tl.pid = pid;
	tl.base_ns = now_ns();

	err = observer_bpf__load(skel);
	if (!err)
		err = observer_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to load/attach BPF programs: %s\n",
			strerror(-err));
		goto out;
	}

	if (events) {
		rb = ring_buffer__new(bpf_map__fd(skel->maps.events), on_event,
				      &tl, NULL);
		if (!rb) {
			fprintf(stderr, "Failed to create the ring buffer\n");
			goto out;
		}
	}

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	fprintf(stderr, "Watching PID %d; Ctrl-C to stop.\n", pid);
	prev_wall = now_ns();
	while (!stopping) {
		wait_interval(rb, interval);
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
	if (rb) {
		ring_buffer__consume(rb); /* events still waiting in the buffer */
		ring_buffer__free(rb);
	}
	if (skel && skel->bss && skel->bss->event_drops)
		fprintf(stderr, "Timeline: %llu events lost (ring buffer full)\n",
			(unsigned long long)skel->bss->event_drops);
	observer_bpf__destroy(skel);
	if (tl.trace) {
		fputs("\n]\n", tl.trace);
		fclose(tl.trace);
		fprintf(stderr,
			"Timeline: %ld records in %s, open it at https://ui.perfetto.dev\n",
			tl.nevents, trace_path);
	}
	free(types_prev);
	free(types_curr);
	free(types_percpu);
	free(percpu);
	return ret;
usage:
	fprintf(stderr,
		"Usage: %s [-i SEC] [-T FILE] [-s USEC] [-a] PID\n"
		"  -i SEC   sampling interval in seconds (default 1)\n"
		"  -T FILE  write a per-thread timeline (Perfetto/Chrome JSON) to FILE\n"
		"  -s USEC  slow syscall threshold for -T and -a (default 100 us)\n"
		"  -a       print every slow syscall to stderr (latency alerts)\n",
		argv[0]);
	return 1;
}
