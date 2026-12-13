#!/bin/sh
# Disk usage per mount point (demo deployment app).
df -P | awk 'NR > 1 {print "mount=" $6, "used_pct=" $5}'
