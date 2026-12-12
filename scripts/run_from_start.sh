#!/bin/bash
# Like run.sh, but the observer is attached BEFORE the observed process runs,
# so short workloads (market-data finishes in a few milliseconds) are captured
# from their first syscall.
#
# The target is started stopped: a shell sends itself SIGSTOP and then execs
# the workload binary, which keeps the same PID. Once the observer is attached
# to that PID, SIGCONT lets it run.
#
# Usage: scripts/run_from_start.sh <workload> <ipc> [role]
#   workload: market-data | cpu-intensive | io-intensive
#   ipc:      shm | unix | net
#   role:     consumer (default) | producer
# Output:     results/<workload>-<ipc>-<role>.json (one JSON object per line)

set -euo pipefail

usage() {
	echo "Usage: $0 <market-data|cpu-intensive|io-intensive> <shm|unix|net> [consumer|producer]" >&2
	exit 1
}

[ $# -ge 2 ] || usage
workload=$1
ipc=$2
role=${3:-consumer}

case $workload in
market-data) prefix=md ;;
cpu-intensive) prefix=cpuint ;;
io-intensive) prefix=io ;;
*) usage ;;
esac

case $ipc in
shm) dir=shm ;;
unix) dir=unix-sock ;;
net) dir=net-sock ;;
*) usage ;;
esac

case $role in
consumer | producer) ;;
*) usage ;;
esac

sudo=sudo
[ "$(id -u)" -eq 0 ] && sudo=
# Ask for the password now: the observer runs in the background, where sudo
# cannot read it from the terminal.
[ -n "$sudo" ] && sudo -v

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
bazel build //... >/dev/null

bin=$root/bazel-bin
out=$root/results/$workload-$ipc-$role.json
mkdir -p "$root/results"
log=$(mktemp)

pids=()
observer=
cleanup() {
	kill -CONT "${pids[@]}" 2>/dev/null || true
	kill "${pids[@]}" 2>/dev/null || true
	[ -n "$observer" ] && $sudo kill -TERM "$observer" 2>/dev/null || true
	wait 2>/dev/null || true
	rm -f "$log"
}
trap cleanup EXIT

# Start "$@" stopped; its PID ends up in $started.
start_stopped() {
	sh -c 'kill -STOP $$; exec "$@"' sh "$@" >/dev/null &
	started=$!
	# Wait until it really is stopped, or a later SIGCONT could arrive
	# before the SIGSTOP and leave it stopped forever.
	until [ "$(ps -o stat= -p "$started" | cut -c1)" = T ]; do
		sleep 0.01
	done
}

# Workloads open their input files relative to the variant directory.
cd "$root/$workload/$dir"
producer_bin=$bin/$workload/$prefix-$ipc-producer
consumer_bin=$bin/$workload/$prefix-$ipc-consumer

if [ "$role" = producer ]; then
	start_stopped "$producer_bin"
	producer=$started
	target=$producer
	pids+=("$producer")
else
	"$producer_bin" >/dev/null &
	producer=$!
	pids+=("$producer")
	sleep 0.5 # the producer must set up the channel first
	start_stopped "$consumer_bin"
	consumer=$started
	target=$consumer
	pids+=("$consumer")
fi

$sudo "$bin/observer/observer" "$target" >"$out" 2>"$log" &
observer=$!

# The observer prints "Watching PID ..." once its programs are attached.
for _ in $(seq 300); do
	grep -q Watching "$log" && break
	# ps, not kill -0: the observer runs as root, so kill -0 gets EPERM.
	if ! ps -p "$observer" >/dev/null; then
		cat "$log" >&2
		exit 1
	fi
	sleep 0.1
done
if ! grep -q Watching "$log"; then
	echo "observer did not attach in 30s:" >&2
	cat "$log" >&2
	exit 1
fi

# Let one empty interval pass, so the workload's activity starts in the
# second sample (plot_results.py drops the first, partial one).
sleep 1.2
kill -CONT "$target"

if [ "$role" = producer ]; then
	sleep 0.5 # the producer must set up the channel first
	"$consumer_bin" >/dev/null &
	consumer=$!
	pids+=("$consumer")
fi

wait "$consumer" "$producer" || true
# Let the observer emit the last interval.
sleep 1.5
$sudo kill -TERM "$observer"
wait "$observer" 2>/dev/null || true
observer=

active=$(grep -vc '"syscall_count":0,' "$out" || true)
echo "Observer output: $out ($(wc -l <"$out") samples, $active with syscalls)"
