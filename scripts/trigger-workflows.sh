#!/bin/sh
# Trigger maple-slop/ast's scheduled workflows from a crontab.
#
# GitHub never starts this repo's `schedule:` runs, so a crontab on our own
# machine starts them with `gh workflow run` instead. The server's cron runs in
# local time (and Debian's cron ignores CRON_TZ), so cron calls this script at
# the top of every hour and the script picks what is due in UTC, matching the
# cron lines in .github/workflows/*.yml:
#
#   enum    0 */6 * * *
#   dns     0 3,9,15,21 * * *
#   scrape  0 12 * * *
#
# crontab:  0 * * * *  /home/maple3142/assets/scripts/trigger-workflows.sh >>$HOME/.cache/ast-cron.log 2>&1
set -u
REPO=maple-slop/ast
PATH="$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin"

hour=$(date -u +%H)
h=${hour#0}

due=""
[ $((h % 6)) -eq 0 ] && due="$due enum.yml"
[ $((h % 6)) -eq 3 ] && due="$due dns.yml"
[ "$hour" = 12 ] && due="$due scrape.yml"

for wf in $due; do
	if gh workflow run -R "$REPO" "$wf"; then
		echo "$(date -u +%FT%TZ) triggered $wf"
	else
		echo "$(date -u +%FT%TZ) FAILED to trigger $wf"
	fi
done
