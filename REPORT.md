# eBPF Market Data Observer - Report

## 1. Setup and method

**Environment.** SO-VM, with Ubuntu 26.04.1 LTS, kernel 7.0.0-38-generic,
12 vCPUs (Intel i9-13900H). The observer is built with Bazel, clang (BPF
target) and libbpf.

**What was measured.** Every workload (`market-data`, `cpu-intensive`,
`io-intensive`) with every IPC mechanism (`shm`, `unix`, `net`), observing the
consumer and the producer separately: 18 runs. The observer prints one JSON
object per second (`results/<workload>-<ipc>-<role>.json`).

**Why not plain `run.sh`.** `run.sh` starts the workload first and attaches the
observer afterwards. Loading and verifying the BPF programs takes a moment, and
the workloads are faster than that:

* `market-data` processes its 100 updates in a few milliseconds; with `run.sh`
  the observer saw nothing (`syscall_count: 0`).
* In `io-intensive net`, the producer finishes in about 0.13 s (the TCP send
  buffer, up to 4 MB here, absorbs all 10,000 messages at once) while the
  consumer keeps working for tens of seconds. With `run.sh` the producer file
  contained only zeros.
We therefore wrote `scripts/run_from_start.sh`.

**Runs are sequential** The variants share fixed resources and parallel runs
would also disturb each other's CPU, disk and scheduling numbers.

**How to run (all at once)**

```console
bazel build //...
scripts/run_all.sh        
```

`scripts/run_all.sh` builds the project, runs all 18 combinations and writes
fresh output to `results/` and `plots/`. The artefacts this report is based on
are kept separately in `artefacts/results/` and `artefacts/plots/`, so a new
run (or `run.sh`) does not overwrite them.

`scripts/plot_results.py` reads `results/*.json` (or `--results DIR`), writes
the figures (`--out DIR`) and prints the summary table below. It drops the first sample of each
run, which only covers the time before the target was resumed.

## 2. How the observer works

```text
 sys_enter    syscall_start[pid_tgid] = now
 sys_exit     duration = now - syscall_start[pid_tgid]
               stats.duration_hist[bucket]++, errors, ...      
               stats_per_syscall[syscall_nr]...                
 sched_switch CPU time, voluntary / involuntary switches
 user space, every second: sum the per-CPU copies, subtract the previous sample
```

* **Filtering.** The target PID is written into the read-only `target_tgid`
  before loading. `bpf_get_current_pid_tgid()` returns `TGID << 32 | TID`(the
  upper half identifies the process, so all its threads are observed).
* **Matching entry and exit.** `syscall_start` is a hash map that has as keys the full
  `pid_tgid` - two threads of the same process can be inside
  syscalls at the same time.
* **Counters.** `stats` is a `PERCPU_ARRAY`: every CPU has its own copy, so the
  BPF programs increment it without atomics; user space reads all copies with
  `bpf_map__lookup_elem()` and adds them up.
* **Intervals.** The kernel counters only grow; `main.c` keeps the previous
  sample and prints the difference, so each line describes one interval.
* **Failure metrics** `unmatched_exits` counts exits without a recorded entry
  `start_failures` counts entry timestamps that could not be stored.
  `sched_process_exit` removes a dying thread's entry, otherwise threads that
  exit inside a syscall would leak map entries.
* **Duration** is the time between `sys_enter` and `sys_exit`. It includes the
  time the thread spends *blocked* inside the syscall, not only the time the
  kernel spends working for it. This is important for reading the results.

## 3. Overview

| workload | ipc | role | samples | syscalls | syscalls/s | errors/s | cpu % | ctx switches/s | top syscall |
|---|---|---|---|---|---|---|---|---|---|
| cpu-intensive | net | consumer | 21 | 10039 | 478 | 0.1 | 90.7 | 13 | recvfrom |
| cpu-intensive | net | producer | 15 | 10043 | 670 | 0.1 | 86.4 | 9 | sendto |
| cpu-intensive | shm | consumer | 114 | 40 | 0 | 0.0 | 98.4 | 10 | mmap |
| cpu-intensive | shm | producer | 148 | 40 | 0 | 0.0 | 92.1 | 11 | mmap |
| cpu-intensive | unix | consumer | 29 | 48 | 2 | 0.1 | 52.0 | 7 | readv |
| cpu-intensive | unix | producer | 33 | 54 | 2 | 0.1 | 56.1 | 11 | writev |
| io-intensive | net | consumer | 40 | 30109 | 753 | 0.1 | 17.5 | 501 | write |
| io-intensive | net | producer | 41 | 10136 | 247 | 0.0 | 0.1 | 0 | sendto |
| io-intensive | shm | consumer | 73 | 30502 | 418 | 0.0 | 26.0 | 291 | futex |
| io-intensive | shm | producer | 40 | 20406 | 510 | 0.2 | 0.4 | 259 | futex |
| io-intensive | unix | consumer | 53 | 30107 | 568 | 0.0 | 23.7 | 385 | write |
| io-intensive | unix | producer | 33 | 10137 | 307 | 0.1 | 0.0 | 2 | sendto |
| market-data | net | consumer | 1 | 139 | 139 | 2.0 | 0.2 | 2 | recvfrom |
| market-data | net | producer | 2 | 148 | 74 | 1.0 | 0.8 | 1 | sendto |
| market-data | shm | consumer | 1 | 40 | 40 | 2.0 | 0.3 | 1 | mmap |
| market-data | shm | producer | 2 | 45 | 22 | 1.0 | 0.2 | 0 | mmap |
| market-data | unix | consumer | 1 | 139 | 139 | 2.0 | 4.5 | 4 | recvfrom |
| market-data | unix | producer | 2 | 149 | 74 | 1.5 | 0.1 | 2 | sendto |

`syscalls` is the total for the run; the per-second columns are means over the
run's samples. To compare IPC mechanisms we use the total: all variants of
a workload move the same data, while the runs last different times.

The `errors` are 1-2 per run and do not come from the IPC: over all 18 runs
they are `access`, `ioctl`, `futex` and `unlink`.

## 4. Which IPC mechanism makes the most system calls? Why?

![Total syscalls per run](artefacts/plots/syscall_totals.png)

![Syscall mix per variant](artefacts/plots/top_syscalls_consumer.png)

| consumer | shm | unix | net |
|---|---|---|---|
| market-data (100 messages) | **40** | 139 (101 `recvfrom`) | 139 (101 `recvfrom`) |
| cpu-intensive (10,000 values; 50,000 for shm) | **40** | **48** (10 `readv`) | 10,039 (10,001 `recvfrom`) |
| io-intensive (10,000 messages) | 30,502 (10,394 `futex`) | 30,107 | 30,109 |

**The socket variants make the most syscalls.** because every message
crosses the kernel: the producer copies it into a kernel buffer with `sendto`
and the consumer copies it out with `recvfrom`. The counts are exact: 10,000
`sendto` for every socket producer, 10,001 `recvfrom` for every consumer (the
extra call returns 0 when the producer closes the connection), and 100 / 101
in `market-data`. The remaining syscalls of every run are not related to IPC, but compute. 

**UNIX and TCP sockets make the same number of syscalls** when the program
uses them the same way (market-data, io-intensive). The difference between
them is the work done per call.

**The API matters as much as the mechanism.** `cpu-intensive unix` sends its
10,000 values with `writev`/`readv`, 1,024 buffers per call:
the whole transfer takes **10** syscalls on each side, against 10,000 for
`cpu-intensive net`, which sends one value per `sendto`.

Producers and the socket buffer. In `io-intensive` the consumer is slow.
The TCP producer never waits, and The UNIX producer writes into a smaller buffer.


## 5. Why does the `shm` variant behave differently?

**The data does not go through the kernel.** Producer and consumer exchange
messages through shared memory, with no syscall per message: `market-data shm`
and `cpu-intensive shm` make **40 syscalls in total**, all at startup.

**The kernel is involved only when a process has to wait.** The buffer is
protected by a `pthread_mutex` / `pthread_cond`, entering the kernel only when a
process must sleep or wake another.

* `market-data`, `cpu-intensive`: nobody waits, so no `futex`.
* `io-intensive`: the consumer is slow (one `fsync` per message), the 100-slot
  buffer fills up and the producer waits: **20,273 `futex`** in total.

Shared memory pays syscalls only under contention; sockets pay one per message
on each side even when nobody waits.

## 6. How does the histogram change between `cpu-intensive` and `io-intensive`?

![Syscall duration distribution, consumer](artefacts/plots/duration_hist_consumer.png)

| consumer | <10us | <100us | <1ms | <10ms | >=10ms | CPU | time in syscalls |
|---|---|---|---|---|---|---|---|
| cpu-intensive net | **98.8 %** | 0.8 | 0.2 | 0.2 | 0.0 | 95 % | 0.7 % |
| io-intensive net | 33.3 % | 29.4 | 3.7 | **32.6 %** | 1.0 | 18 % | 98 % |
| io-intensive shm | 2.9 % | **52.0 %** | 9.9 | **32.3 %** | 2.9 | 26 % | 99 % |

**cpu-intensive:** almost all syscalls take under 10 us and the process is on
the CPU 90-99 % of the time: the work happens in user space.

**io-intensive:** a third of the syscalls take milliseconds. These are the
`fsync` calls, which wait for the disk. The process spends 98-99 % of its time inside syscalls and uses only
18-26 % of a CPU.

The duration includes blocking, so a few `cpu-intensive` calls are also long.

## 7. Limitations

* Syscall duration includes blocking, not only kernel work.
* Single runs on one VM; `fsync` latency depends on the virtual disk.
* `market-data` fits in one sample, so only totals are meaningful for it.
* CPU time is credited when a thread leaves the CPU, so single samples can
  exceed 100 %.
* p50 / p99 / max come from a log2 histogram (accurate within a factor of 2).
* Syscall names use the x86_64 table.
* The observer's own overhead was not measured.

## 8. Additional features

### 8.1 Per-syscall breakdown with names

* For each syscall in the interval: calls, errors, total time and a
  duration histogram, printed by name.
* Used a second `PERCPU_ARRAY` indexed by the syscall number (`ctx->id` in
  `sys_exit`); names from `observer/syscall_names.h`, generated from
  `asm/unistd_64.h`.
* Shows the answers to questions 1 and 2 (one `recvfrom` per message,
  `futex` only under contention, `fsync` as the slow call). The counts always
  add up to `syscall_count`.

### 8.2 CPU time, CPU % and context switches

* `cpu_time_ms`, `cpu_percent`, voluntary / involuntary context
  switches.
* Used `sched_switch` - on-CPU time per thread between switch-in and
  switch-out; a switch is involuntary when the thread was preempted or
  was still runnable (`prev_state == 0`), the same rule the kernel uses
  for `nvcsw` / `nivcsw` in `/proc/PID/status`.
*  Waiting for (voluntary switches) and computing (`cpu-intensive`
  90-99 % CPU) versus waiting for I/O (`io-intensive` 18-26 %).

### 8.3 Time in syscalls and p50 / p99 / max latency

* `syscall_time_percent`, `p50_us`, `p99_us`, `max_us`.
* Every duration is summed and added to a 40-bucket log2 histogram;
  percentiles are read from it.
* `io-intensive` consumers: p50 ~131 us but p99 8-134 ms.

### 8.4 Others

* `-i SEC`: sampling interval.
* `dashboard/`: live web dashboard of the observer output
![Dashboard overview](artefacts/plots/dashboard.png)

* `scripts/run_from_start.sh`, `run_all.sh`, `plot_results.py`: measurement
  from the first syscall, all 18 runs, plots and summary table.

### 8.5 Per-thread timeline (Perfetto) and latency alerts

* `-T FILE`: writes a timeline of every thread of the observed process in
  the Chrome / Perfetto JSON format; open it at https://ui.perfetto.dev.
  Each thread has a track with `running` (with the CPU), `runnable (waiting
  for CPU)` and `blocked` slices, plus a second track with its slow syscalls
  (name, duration, return value).
* `-s USEC`: a syscall is "slow" if it takes at least USEC (default 100 us).
* `-a`: prints every slow syscall to stderr as it happens:
  `[slow] tid 1234 (consumer): fsync took 4.210 ms, ret 0`.
* Used a `RINGBUF` map: `sched_switch` sends one event per on-CPU and
  off-CPU interval, `sys_exit` sends slow syscalls. A `HASH` map keeps when
  and how (runnable or not) each thread left the CPU.
* Events are submitted with `BPF_RB_NO_WAKEUP` and drained every 100 ms.
  Waking the observer for each event made it take the CPU from the
  observed thread, which caused another switch and another event (120 MB of
  trace in 3.5 s). Lost events are counted and reported at exit.
* Without `-T` / `-a` nothing is sent and the JSON output is unchanged, so
  the scripts work as before.

## 9. AI Support
Generating scripts for beautifying plots, dynamic dashboard generating, fixed bugs in source code, clarifying concepts (eBPF, tracepoint, Bazel, log2-percentiles).
We ussed guiding with TODOs, it never provided code completely, checked reports/plots on the resulted data.
