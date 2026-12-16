#!/bin/sh
# Trigger maple-slop/ast's scheduled workflows from a crontab.
#
# GitHub never starts this repo's `schedule:` runs, so a crontab on our own
# machine starts them with `gh workflow run` instead. The server's cron runs in
# local time (and Debian's cron ignores CRON_TZ), so cron calls this script at
# minutes 0 and 10 of every hour and the script picks what is due in UTC,
# matching the cron lines in .github/workflows/*.yml:
#
#   enum    0 */6 * * *
#   dns     10 5,11,17,23 * * *
#   scrape  0 12 * * *
#
# crontab:  0,10 * * * *  /home/maple3142/assets/scripts/trigger-workflows.sh >>$HOME/.cache/ast-cron.log 2>&1
set -u
REPO=maple-slop/ast
PATH="$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin"

hour=$(date -u +%H)
min=$(date -u +%M)
h=${hour#0}

due=""
case "$min" in
00)
	[ $((h % 6)) -eq 0 ] && due="$due enum.yml"
	[ "$hour" = 12 ] && due="$due scrape.yml"
	;;
10)
	case "$hour" in 05 | 11 | 17 | 23) due="$due dns.yml" ;; esac
	;;
esac

for wf in $due; do
	if gh workflow run -R "$REPO" "$wf"; then
		echo "$(date -u +%FT%TZ) triggered $wf"
	else
		echo "$(date -u +%FT%TZ) FAILED to trigger $wf"
	fi
done
