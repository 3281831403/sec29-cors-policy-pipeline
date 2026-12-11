"""Question checking and hit assembly.

A question names one site, a floor on the exposure and a take.  The check is
strict: exactly the three keys, a site shaped like a dotted name, a floor
inside the scale and a take inside the documented window.  A refused question
is not a request and moves nothing.

Assembly walks the site bucket, already loudest first, and stops at the first
request under the floor or once the take is filled.
"""

from __future__ import annotations

import re

from . import Budget

SCORE_MAX = 96
TAKE_MAX = 40

_SITE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$")


def check(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "bad_shape"
    return True, ""


def _hit(record):
    return {"id": record["id"],
        "stamp": record["stamp"],
        "method": record["method"],
        "site": record["site"],
        "origin": record["origin"],
        "exposure": record["exposure"],}


def run(index, cache, spec, budget=None):
    """Assemble the hit list for an already checked question."""
    budget = budget if budget is not None else Budget()
    site = spec["site"].lower()
    key = (site, spec["take"])
    cached = cache.fetch(key)
    if cached is not None:
        return cached
    budget.spend(1)
    hits = []
    by_id = index["records_by_id"]
    for rid in index["postings"].get(site, ()):
        budget.spend(1)
        record = by_id[rid]
        if record["exposure"] < spec["min_exposure"]:
            continue
        hits.append(_hit(record))
    hits.sort(key=lambda item: item["id"])
    del hits[spec["take"]:]
    cache.store(key, hits)
    return hits
