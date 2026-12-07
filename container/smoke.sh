#!/usr/bin/env bash
# Smoke test of the scanner image with the real ClamAV, run inside the image by CI (and by hand):
#   freshclam   downloads the signature databases into /clamav
#   scan        runs `scanner --local` over /smoke/*.tar.gz and checks what it found
# `scan` prints the time and the peak memory of the container (cgroup v2), which is what Lambda's memory size
# has to cover: it is run in a container of its own, so the number is clamscan, the rules and the scanner only.
set -euo pipefail
mode="${1:?freshclam or scan}"

case "$mode" in
  freshclam)
    cat > /tmp/freshclam.conf <<CONF
DatabaseDirectory /clamav
DatabaseMirror database.clamav.net
DNSDatabaseInfo no
ScriptedUpdates no
CONF
    start=$(date +%s)
    freshclam --config-file=/tmp/freshclam.conf --stdout
    echo "freshclam: $(( $(date +%s) - start )) s"
    ls -l /clamav
    ;;
  scan)
    fail=0
    for sample in clean eicar; do
      start=$(date +%s.%N)
      /usr/local/bin/scanner --local "/smoke/$sample.tar.gz" --db-dir /clamav > "/tmp/$sample.json" 2> "/tmp/$sample.err" || { cat "/tmp/$sample.err"; fail=1; }
      end=$(date +%s.%N)
      awk -v name="$sample" -v start="$start" -v end="$end" 'BEGIN { printf "%s: %.1f s\n", name, end - start }'
      cat "/tmp/$sample.err"
    done
    # The clean plugin is clean with every layer run; EICAR is found by ClamAV (and by YARA).
    grep -q '"verdict": "clean"' /tmp/clean.json || { echo "clean plugin is not clean"; cat /tmp/clean.json; fail=1; }
    grep -q '"clamav": true' /tmp/clean.json || { echo "ClamAV did not run on the clean plugin"; fail=1; }
    grep -q '"malware.signature"' /tmp/eicar.json || { echo "ClamAV did not find EICAR"; cat /tmp/eicar.json; fail=1; }
    grep -q '"verdict": "reject"' /tmp/eicar.json || { echo "EICAR is not rejected"; fail=1; }
    if [ -r /sys/fs/cgroup/memory.peak ]; then
      echo "peak memory of the container: $(( $(cat /sys/fs/cgroup/memory.peak) / 1048576 )) MiB"
    fi
    exit "$fail"
    ;;
  *) echo "unknown mode $mode"; exit 2 ;;
esac
