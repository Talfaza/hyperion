#!/bin/sh
# On removal (not upgrade) stop and disable the service. dpkg passes
# "remove"; rpm passes the number of versions left, 0 on removal.
set -e
case "$1" in
remove | 0)
	if [ -d /run/systemd/system ]; then
		systemctl --no-reload disable --now hyperion-watch.service >/dev/null 2>&1 || true
	fi
	;;
esac
