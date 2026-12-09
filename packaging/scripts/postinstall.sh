#!/bin/sh
# Pick up the new unit; restart the service only if it was already running
# (an upgrade). A fresh install leaves it disabled.
set -e
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
	systemctl try-restart hyperion-watch.service >/dev/null 2>&1 || true
fi
