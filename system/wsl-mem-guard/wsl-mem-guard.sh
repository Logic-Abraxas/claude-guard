#!/usr/bin/env bash
set -euo pipefail

# Count contiguous free blocks >= order 8 (1MB / 2MB / 4MB) per zone in /proc/buddyinfo
# Fields: Node 0, zone DMA32 o0 o1 o2 o3 o4 o5 o6 o7 o8 o9 o10 -> $13,$14,$15 are order 8,9,10
min_high_order=$(awk '
  $3 == "zone" && ($4 == "DMA32" || $4 == "Normal") {
    c = $13 + $14 + $15
    if (min == "" || c < min) min = c
  }
  END { print (min == "" ? 999 : min) }
' /proc/buddyinfo)

if [ "${min_high_order}" -lt 8 ]; then
  echo 1 > /proc/sys/vm/compact_memory 2>/dev/null || true
  min_after=$(awk '
    $3 == "zone" && ($4 == "DMA32" || $4 == "Normal") {
      c = $13 + $14 + $15
      if (min == "" || c < min) min = c
    }
    END { print (min == "" ? 999 : min) }
  ' /proc/buddyinfo)
  if [ "${min_after}" -lt 4 ]; then
    echo 2 > /proc/sys/vm/drop_caches 2>/dev/null || true
    echo 1 > /proc/sys/vm/compact_memory 2>/dev/null || true
  fi
fi

# If pagecache + reclaimable slab exceeds 5GB, gently trim dentry/inode slab cache
cache_kb=$(awk '/^(Cached|SReclaimable):/ { s += $2 } END { print s + 0 }' /proc/meminfo)
if [ "${cache_kb}" -gt 5242880 ]; then
  echo 2 > /proc/sys/vm/drop_caches 2>/dev/null || true
fi
