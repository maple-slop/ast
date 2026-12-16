#!/usr/bin/env bash
# Publish data from results/ (a checkout of the data branch) as a new
# single-commit data branch, so the branch never accumulates history.
#
# Usage: scripts/push-data.sh <message> <path>...
#   <path>  paths relative to results/ that this job owns, e.g. enum/hackerone
#
# Several jobs push to the same branch. Each run takes the current branch tip,
# replaces only its own paths with its local versions, and pushes with
# --force-with-lease, retrying when another job pushed in between.
set -euo pipefail

msg=$1
shift
[ $# -gt 0 ] || { echo "usage: $0 <message> <path>..." >&2; exit 2; }

cd "$(dirname "$0")/../results"
saved=$(mktemp -d)
trap 'rm -rf "$saved"' EXIT

# Keep this job's version of its paths before resetting to the remote tip.
# A missing path is an error: it would silently keep the remote copy
# (e.g. passing "index.json" when the file is "index.json.zst").
for p in "$@"; do
	if [ ! -e "$p" ]; then
		echo "push-data: owned path '$p' does not exist in results/" >&2
		exit 1
	fi
	mkdir -p "$saved/$(dirname "$p")"
	cp -a "$p" "$saved/$p"
done

for attempt in 1 2 3 4 5 6 7 8; do
	git fetch -q --depth=1 origin data
	base=$(git rev-parse FETCH_HEAD)
	git reset -q --hard "$base"
	git clean -fdqx
	for p in "$@"; do
		rm -rf "$p"
		mkdir -p "$(dirname "$p")"
		cp -a "$saved/$p" "$p"
	done
	git add -A
	if git diff --cached --quiet "$base"; then
		echo "no data changes"
		exit 0
	fi
	commit=$(git commit-tree "$(git write-tree)" -m "$msg")
	if git push -q --force-with-lease="data:$base" origin "$commit:refs/heads/data"; then
		echo "data branch updated: $commit"
		exit 0
	fi
	echo "push attempt $attempt lost a race, retrying"
	sleep $((RANDOM % 10 + 5))
done
echo "push failed after 8 attempts" >&2
exit 1
