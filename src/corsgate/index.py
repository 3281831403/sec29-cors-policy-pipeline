"""Site postings over accepted requests.

A question names one site, so every request is filed under the pair of labels
its origin host ends with; a bare quad files under a bucket of its own.  Each
bucket is ordered loudest first, ties falling back to the older stamp and then
to intake order, so a reader can stop as soon as the floor is crossed or the
take is filled.

The payload is one compact JSON document: rows are positional arrays and the
site table is the only map, which keeps the bytes close to the data.  Nothing
in the payload depends on the wall clock, so two builds of one batch write
the same bytes.
"""

from __future__ import annotations

import json

from . import Budget
from . import ingest as ingest_mod

_MAGIC = "CG1"
_ROW = ("stamp", "method", "origin", "path", "headers", "credentials")


def bucket_of(record):
    """The site bucket one request belongs to."""
    return record["site"]


def _rank(record):
    return (-record["exposure"], record["stamp"], record["id"])


def build(records, budget=None):
    """File every request under its site; one unit per record and per filing."""
    budget = budget if budget is not None else Budget()
    postings = {}
    for record in records:
        budget.spend(1)
        bucket = bucket_of(record)
        budget.spend(1)
        postings.setdefault(bucket, []).append(record["id"])
    by_id = {record["id"]: record for record in records}
    for ids in postings.values():
        ids.sort(key=lambda rid: _rank(by_id[rid]))
    return {
        "records": list(records),
        "records_by_id": by_id,
        "postings": postings,
        "vocab": sorted(postings),
    }


def serialize(index):
    """Write the index out as bytes."""
    payload = {
        "m": _MAGIC,
        "r": [
            [row["stamp"], row["method"], row["origin"], row["path"],
             ",".join(row["headers"]) if row["headers"] else "-",
             row["credentials"]]
            for row in index["records"]
        ],
        "p": {bucket: list(ids) for bucket, ids in index["postings"].items()},
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def deserialize(data):
    """Rebuild an index from :func:`serialize` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown index payload")
    records = []
    for rid, row in enumerate(payload["r"]):
        stamp, method, origin, path, header_text, credentials = row
        host, _port = ingest_mod.split_origin(origin)
        headers = [] if header_text == "-" else header_text.split(",")
        records.append({
            "id": rid,
            "stamp": stamp,
            "method": method,
            "origin": origin,
            "site": ingest_mod.site_of(host),
            "path": path,
            "headers": headers,
            "credentials": credentials,
            "exposure": ingest_mod.score_of(method, host, path, headers,
                                            credentials),
        })
    postings = {bucket: list(ids) for bucket, ids in payload["p"].items()}
    return {
        "records": records,
        "records_by_id": {record["id"]: record for record in records},
        "postings": postings,
        "vocab": sorted(postings),
    }
