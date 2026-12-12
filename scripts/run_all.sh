#!/bin/bash
# Run every workload / IPC / role combination under the observer, then plot.
#
# Each run uses run_from_start.sh, so the observer is attached before the
# process starts. Runs are sequential: the variants share fixed ports, socket
# paths and shared-memory names, and parallel runs would disturb the numbers.
# Takes about 15-20 minutes and needs sudo for the observer.
#
# Usage: scripts/run_all.sh
# Output: results/*.json, plots/*.png (the submitted artefacts are kept in
#         artefacts/, which this script never writes to)

set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)

# Compile everything first, so a build error stops here and not mid-run.
(cd "$root" && bazel build //...) || exit 1

# Ask for the password once, up front.
[ "$(id -u)" -eq 0 ] || sudo -v || exit 1

failed=()
for w in market-data cpu-intensive io-intensive; do
	for i in shm unix net; do
		for r in consumer producer; do
			echo "=== $w $i $r"
			if ! "$here/run_from_start.sh" "$w" "$i" "$r"; then
				failed+=("$w $i $r")
			fi
		done
	done
done

python3 "$here/plot_results.py" --results "$root/results" --out "$root/plots"

if [ ${#failed[@]} -gt 0 ]; then
	echo "Failed runs:" >&2
	printf '  %s\n' "${failed[@]}" >&2
	exit 1
fi
echo "All runs completed."
