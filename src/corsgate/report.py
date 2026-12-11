"""Run summary.

Twelve fixed keys and nothing else: the counts an analyst copies into a ticket,
the two store counters, the three busiest sites, the total exposure and a
version.  The text form is the same document with sorted keys, so two runs over
one batch render byte for byte the same line.
"""

from __future__ import annotations

import json


def _rollup(records):
    counts = {}
    for row in records:
        key = row["site"]
        counts[key] = counts.get(key, 0) + 1
    return sorted(counts, key=lambda key: (-counts[key], key))[:3]


def build(state):
    """Collect the counters for a run."""
    stats = state["stats"]
    cache_stats = state["cache"].stats()
    records = state["records"]
    return {
        "accepted": int(stats.get("accepted", 0)),
        "rejected": int(stats.get("rejected", 0)),
        "reject_reasons": dict(stats.get("reject_reasons", {})),
        "records": int(stats.get("accepted", 0)),
        "sites": len(state["index"]["vocab"]),
        "requests": int(stats.get("requests", 0)),
        "hits": int(stats.get("hits", 0)),
        "cache_hits": int(cache_stats["hits"]),
        "cache_misses": int(cache_stats["misses"]),
        "top_sites": _rollup(records),
        "exposure_total": sum(row["exposure"] for row in records),
        "version": "1",
    }


def render(report):
    """Render a summary as text."""
    return json.dumps(report, indent=1, sort_keys=True)
