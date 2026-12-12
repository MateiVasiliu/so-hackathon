#!/usr/bin/env python3
"""Live web dashboard for the eBPF observer.

The observer prints one JSON object per sampling interval. This script reads
those lines, keeps the most recent ones in memory and serves a web page that
draws them as a live, ECG-style monitor, plus a comparison table built from
the results/*.json files written by run.sh.

Usage (run from the directory that contains MODULE.bazel):

  # live: pipe the observer straight into the dashboard
  sudo ./bazel-bin/observer/observer $(pgrep -n md-unix-consumer) \
      | python3 dashboard/dashboard.py

  # follow a results file while run.sh is writing it
  python3 dashboard/dashboard.py --follow results/market-data-unix-consumer.json

  # replay a finished run at 1 sample per second (handy for demos)
  python3 dashboard/dashboard.py --replay results/io-intensive-net-consumer.json --loop

Then open http://localhost:8000 in a browser.

Only the Python standard library is used.
"""

import argparse
import glob
import json
import os
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE = os.path.join(HERE, "dashboard.html")
MAX_SAMPLES = 600  # ~10 minutes at 1 sample/s


class Store:
    """Thread-safe buffer of the most recent observer samples."""

    def __init__(self):
        self.lock = threading.Lock()
        self.samples = deque(maxlen=MAX_SAMPLES)
        self.seq = 0          # increasing id, so the page asks only for new samples
        self.done = False     # input ended (observer stopped, replay finished)
        self.source = "waiting for input"

    def add(self, sample):
        with self.lock:
            self.seq += 1
            sample["_seq"] = self.seq
            self.samples.append(sample)

    def reset(self):
        with self.lock:
            self.samples.clear()

    def since(self, seq):
        with self.lock:
            new = [s for s in self.samples if s["_seq"] > seq]
            return new, self.done, self.source


store = Store()


def parse_line(line):
    """Return the JSON object on this line, or None for anything else."""
    line = line.strip()
    if not line.startswith("{"):
        return None
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    return obj if isinstance(obj, dict) else None


def read_stream(stream, name):
    """Live mode: one sample per line from stdin, until the observer exits."""
    store.source = name
    for line in stream:
        sample = parse_line(line)
        if sample is not None:
            store.add(sample)
    store.done = True


def follow_file(path):
    """Like `tail -f`: wait for the file, then read lines as they appear.

    run.sh truncates the file at the start of every run, so a shrinking file
    means a new run: start over from the beginning.
    """
    store.source = "following " + path
    while not os.path.exists(path):
        time.sleep(0.5)
    with open(path) as f:
        partial = ""
        while True:
            line = f.readline()
            if not line:
                if os.path.getsize(path) < f.tell():
                    f.seek(0)
                    partial = ""
                    store.reset()
                time.sleep(0.2)
                continue
            partial += line
            if partial.endswith("\n"):
                sample = parse_line(partial)
                partial = ""
                if sample is not None:
                    store.add(sample)


def replay_file(path, speed, loop):
    """Replay a finished run, one sample every 1/speed seconds."""
    store.source = "replay of " + os.path.basename(path)
    with open(path) as f:
        samples = [s for s in map(parse_line, f) if s is not None]
    while samples:
        for sample in samples:
            store.add(dict(sample))
            time.sleep(1.0 / speed)
        if not loop:
            break
    store.done = True


def split_name(name):
    """market-data-shm-consumer -> ("market-data", "shm", "consumer")."""
    parts = name.split("-")
    if len(parts) < 3:
        return name, "", ""
    return "-".join(parts[:-2]), parts[-2], parts[-1]


def summarize(path):
    """One table row for a results file: averages and maxima over its samples."""
    with open(path) as f:
        samples = [s for s in map(parse_line, f) if s is not None]
    workload, ipc, role = split_name(os.path.basename(path)[: -len(".json")])

    def values(key):
        return [s[key] for s in samples if isinstance(s.get(key), (int, float))]

    def avg(key):
        v = values(key)
        return sum(v) / len(v) if v else None

    def peak(key):
        v = values(key)
        return max(v) if v else None

    return {
        "workload": workload,
        "ipc": ipc,
        "role": role,
        "samples": len(samples),
        "syscalls_per_s": avg("syscall_count"),
        "errors_per_s": avg("syscall_errors"),
        "cpu_percent": avg("cpu_percent"),
        "syscall_time_percent": avg("syscall_time_percent"),
        "switches_per_s": avg("context_switches"),
        "voluntary_per_s": avg("voluntary_switches"),
        "involuntary_per_s": avg("involuntary_switches"),
        "p50_us": avg("p50_us"),
        "p99_us": peak("p99_us"),
        "max_us": peak("max_us"),
    }


def make_handler(results_dir):
    class Handler(BaseHTTPRequestHandler):
        def send_json(self, obj):
            body = json.dumps(obj).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            url = urlparse(self.path)
            if url.path in ("/", "/index.html"):
                with open(PAGE, "rb") as f:
                    body = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif url.path == "/api/live":
                try:
                    since = int(parse_qs(url.query).get("since", ["0"])[0])
                except ValueError:
                    since = 0
                samples, done, source = store.since(since)
                self.send_json({"samples": samples, "done": done, "source": source})
            elif url.path == "/api/results":
                files = sorted(glob.glob(os.path.join(results_dir, "*.json")))
                self.send_json({"dir": results_dir,
                                "rows": [summarize(p) for p in files]})
            else:
                self.send_error(404)

        def log_message(self, fmt, *args):
            pass  # keep the terminal quiet

    return Handler


def main():
    parser = argparse.ArgumentParser(
        description="Live web dashboard for the eBPF observer.")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--host", default="127.0.0.1",
                        help="address to listen on (default: local only)")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--follow", metavar="FILE",
                        help="read samples from FILE as it grows")
    source.add_argument("--replay", metavar="FILE",
                        help="replay a finished results file")
    parser.add_argument("--speed", type=float, default=1.0,
                        help="replay speed in samples per second (default 1)")
    parser.add_argument("--loop", action="store_true",
                        help="restart the replay when it ends")
    parser.add_argument("--results", metavar="DIR",
                        default=os.path.join(HERE, "..", "results"),
                        help="directory with results/*.json for the table")
    args = parser.parse_args()

    if args.replay:
        target, targs = replay_file, (args.replay, args.speed, args.loop)
    elif args.follow:
        target, targs = follow_file, (args.follow,)
    elif not sys.stdin.isatty():
        target, targs = read_stream, (sys.stdin, "live from observer")
    else:
        target = None
        store.source = "no live input (results table only)"
        print("No live input: pipe the observer in, or use --follow/--replay.",
              file=sys.stderr)
    if target:
        threading.Thread(target=target, args=targs, daemon=True).start()

    results_dir = os.path.abspath(args.results)
    server = ThreadingHTTPServer((args.host, args.port), make_handler(results_dir))
    print(f"Dashboard: http://localhost:{args.port}  (Ctrl-C to stop)",
          file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
