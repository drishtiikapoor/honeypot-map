#!/bin/sh
# Daily disk cleanup for the honeypot. Safe to run repeatedly.
V=/var/lib/docker/volumes/honeypot-map_cowrie-var/_data
KEEP_DAYS=14

# Old rotated Cowrie logs (cowrie.json.YYYY-MM-DD, cowrie.log.YYYY-MM-DD), session recordings, bot downloads.
find "$V/log/cowrie" -type f -name 'cowrie.*.*' -mtime +$KEEP_DAYS -delete 2>/dev/null
find "$V/lib/cowrie/tty" -type f -mtime +$KEEP_DAYS -delete 2>/dev/null
find "$V/lib/cowrie/downloads" -type f ! -name .gitignore -mtime +$KEEP_DAYS -delete 2>/dev/null

# Emergency brake: if the disk is over 85% full, drop recordings and downloads now.
USED=$(df --output=pcent / | tail -1 | tr -dc 0-9)
if [ "$USED" -gt 85 ]; then
  echo "disk at ${USED}%: clearing tty recordings and downloads"
  find "$V/lib/cowrie/tty" -type f -delete 2>/dev/null
  find "$V/lib/cowrie/downloads" -type f ! -name .gitignore -delete 2>/dev/null
fi

# Old Docker images and build cache from rebuilds.
docker image prune -f >/dev/null
docker builder prune -f --filter until=168h >/dev/null

echo "cleanup done, disk at $(df --output=pcent / | tail -1 | tr -d ' ')"
