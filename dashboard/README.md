# Live dashboard

A web page that shows the observer's output as a live, ECG-style monitor,
plus a comparison table of every run in `results/`.

Only the Python standard library is needed. Run the commands from the
directory that contains `MODULE.bazel`, then open <http://localhost:8000>.

```console
# live: pipe the observer straight into the dashboard
sudo ./bazel-bin/observer/observer $(pgrep -n md-unix-consumer) | python3 dashboard/dashboard.py

# follow a results file while run.sh is writing it
python3 dashboard/dashboard.py --follow results/market-data-unix-consumer.json

# replay a finished run (1 sample/s; --speed to change, --loop to repeat)
python3 dashboard/dashboard.py --replay results/io-intensive-net-consumer.json --loop
```

What the page shows:

* **Monitor**: one heartbeat per sample. Its height is the selected metric
  (syscalls/s, CPU %, syscall time % or context switches/s), scaled to the
  last minute for counts and to 0-100 % for percentages. Click a readout on
  the right to switch the trace. A flat line means the process did nothing
  in that interval.
* **Panels**: p50/p99/max latency, the 5-bucket duration histogram, health
  counters, voluntary vs. involuntary switches and a session summary.
  A per-syscall breakdown appears automatically if the samples contain one.
* **All runs**: averages per `results/*.json` file, sortable by column.
  *Copy as Markdown* puts the table on the clipboard for `REPORT.md`.

The server listens on `127.0.0.1` only. It reads the observer's JSON and
never touches the observer or the workloads.
