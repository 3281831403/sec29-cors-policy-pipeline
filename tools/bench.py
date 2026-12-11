"""Print the current value of every counted target next to its threshold.

Run from the repository root::

    python tools/bench.py

The batch is generated here, so the numbers move only when the implementation
moves.  Every line is one target: current value, comparison, threshold, verdict.
The last line repeats the readings in machine readable form.
"""

from __future__ import annotations

import gc
import json
import sys
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from corsgate import Budget, index, pipeline  # noqa: E402


import random
import re

CORPUS = 360
BAD = 18
QUERIES = 26
CAPACITY = 8

LARGE_CORPUS = 3600
LARGE_BAD = 180
LARGE_QUERIES = 260

ACC_MIN = 0.95
QOPS_MAX = 164
QOPS_ONE_MAX = 68
WARM_RATIO_MAX = 0.05
BYTES_MAX = 39770
BUILD_MAX = 1456
LARGE_QOPS_MAX = 1882
MEM_MAX = 2999185
ACCEPTED = CORPUS - BAD
LARGE_ACCEPTED = LARGE_CORPUS - LARGE_BAD

CAPACITIES = (0, 1, 4, 7)

SITES = ("partner.example", "vendor.market", "cdn.edge-net", "portal.corp-net",
         "lab.mesh-net", "api.sandbox-net", "assets.brand-net", "docs.open-net")
HOSTS = ("www", "cdn", "api", "auth", "static", "sync")
PATHS = ("/", "/checkout", "/orders/7", "/profile", "/api/v2/items", "/report/2024",
         "/settings/keys", "/download/9")
HEADER_POOL = ("cookie", "authorization", "x-api-key", "x-csrf-token", "accept",
               "content-type", "x-trace-id", "origin")
METHOD_CHOICES = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")
FLOORS = (0, 20, 45, 60)
BUCKETS = SITES
VALUE_KEY = "exposure"
HIT_KEYS = {"id", "stamp", "method", "site", "origin", "exposure"}
REPORT_KEYS = {"accepted", "rejected", "reject_reasons", "records", "sites",
               "requests", "hits", "cache_hits", "cache_misses", "top_sites",
               "exposure_total", "version"}
TOP_KEY = "top_sites"
BUCKET_KEY = "sites"
CODES = ("bad_fields", "bad_stamp", "bad_method", "bad_origin", "bad_path",
         "bad_headers", "bad_credentials")

_LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
_HOST = re.compile(r"^%s(?:\.%s)+$" % (_LABEL, _LABEL))
_QUAD = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
_HEADER = re.compile(r"^[a-z0-9-]{1,32}$")


def quad_ok(text):
    found = _QUAD.match(text)
    if not found:
        return False
    return all(int(part) <= 255 for part in found.groups())


def split_ref(origin):
    lowered = origin.lower()
    for scheme in ("https://", "http://"):
        if lowered.startswith(scheme):
            rest = lowered[len(scheme):]
            break
    else:
        return None
    if not rest or "/" in rest or "@" in rest:
        return None
    if ":" in rest:
        host, port = rest.rsplit(":", 1)
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            return None
    else:
        host, port = rest, ""
    return host, port


def site_ref(host):
    if quad_ok(host):
        return "literal.ip"
    return ".".join(host.split(".")[-2:])


def score_ref(method, host, path, headers, credentials):
    sensitive = 0
    for name in headers:
        if name in ("authorization", "cookie", "x-api-key", "x-csrf-token"):
            sensitive += 1
    return (
        {"GET": 0, "HEAD": 0, "OPTIONS": 2, "POST": 12, "PUT": 16,
         "PATCH": 16, "DELETE": 18}[method]
        + 8 * sensitive
        + (6 if path == "/" else 0)
        + (15 if credentials else 0)
        + (12 if quad_ok(host) else 0)
    )


def make_lines(seed, n):
    """Deterministic batch of well formed request records."""
    rng = random.Random(seed)
    stamp = 1655000000
    out = []
    for _ in range(n):
        stamp += rng.randint(1, 12)
        method = rng.choice(METHOD_CHOICES)
        roll = rng.random()
        if roll < 0.08:
            host = "10.%d.%d.%d" % (rng.randint(0, 60), rng.randint(0, 200),
                                    rng.randint(1, 250))
        else:
            host = "%s.%s" % (rng.choice(HOSTS), rng.choice(SITES))
        scheme = "https" if rng.random() < 0.74 else "http"
        origin = "%s://%s" % (scheme, host)
        if rng.random() < 0.12:
            origin += ":%d" % rng.choice((8443, 3000, 5000))
        path = rng.choice(PATHS)
        picks = rng.randint(0, 3)
        names = [rng.choice(HEADER_POOL) for _ in range(picks)]
        header_text = ",".join(sorted(set(names))) if names else "-"
        flag = "1" if rng.random() < 0.34 else "0"
        out.append("%d;%s;%s;%s;%s;%s" % (stamp, method, origin, path, header_text, flag))
    return out


def bad_lines():
    """Eighteen broken lines spread over the seven refusal codes."""
    s = "1655000000"
    o = "https://www.partner.example"
    p = "/orders/7"
    long_path = "/" + "a" * 130
    many = ",".join("h%d" % i for i in range(9))
    return [
        "no-semicolons-here",
        "%s;GET;%s;%s;cookie;0;extra" % (s, o, p),
        "165500000;GET;%s;%s;cookie;0" % (o, p),
        "1200000000;GET;%s;%s;cookie;0" % (o, p),
        "16550000x0;GET;%s;%s;cookie;0" % (o, p),
        "1950000000;GET;%s;%s;cookie;0" % (o, p),
        "%s;FETCH;%s;%s;cookie;0" % (s, o, p),
        "%s;;%s;%s;cookie;0" % (s, o, p),
        "%s;GET;ftp://www.partner.example;%s;cookie;0" % (s, p),
        "%s;GET;https://partner;%s;cookie;0" % (s, p),
        "%s;GET;https://www.partner.example:99999;%s;cookie;0" % (s, p),
        "%s;GET;%s;checkout;cookie;0" % (s, o),
        "%s;GET;%s;%s;cookie;0" % (s, o, long_path),
        "%s;GET;%s;/orders 7;cookie;0" % (s, o),
        "%s;GET;%s;%s;bad header;0" % (s, o, p),
        "%s;GET;%s;%s;%s;0" % (s, o, p, many),
        "%s;GET;%s;%s;cookie;2" % (s, o, p),
        "%s;GET;%s;%s;cookie;" % (s, o, p),
    ]


def malformed_lines():
    """The same eighteen, read again for the reason tally."""
    return bad_lines()


def batch_with_rejects(seed, total, bad):
    """A batch of ``total`` lines that carries ``bad`` broken ones."""
    good = make_lines(seed, total - bad)
    half = len(good) // 2
    noisy = bad_lines() * (bad // len(bad_lines()))
    return good[:half] + noisy + good[half:]


def upper_lines(seed, n):
    """The batch with method and origin upper-cased instead."""
    out = []
    for line in make_lines(seed, n):
        stamp, method, origin, path, header_text, flag = line.split(";")
        out.append("%s;%s;%s;%s;%s;%s" % (stamp, method.upper(), origin.upper(),
                                          path, header_text, flag))
    return out


def parse_reference(lines):
    """Independent reading of a batch, used as ground truth."""
    records = []
    for line in lines:
        parts = line.strip().split(";")
        if len(parts) != 6:
            continue
        stamp_text, method, origin, path, header_text, flag = parts
        if len(stamp_text) != 10 or not stamp_text.isdigit():
            continue
        stamp = int(stamp_text)
        if not 1600000000 <= stamp <= 1900000000:
            continue
        method = method.upper()
        if method not in ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"):
            continue
        split = split_ref(origin)
        if split is None:
            continue
        host, port = split
        if not (_HOST.match(host) or quad_ok(host)):
            continue
        if len(path) > 120 or not path.startswith("/") or " " in path:
            continue
        if header_text == "-":
            headers = []
        else:
            headers = header_text.lower().split(",")
            if len(headers) > 8:
                continue
            if any(not _HEADER.match(name) for name in headers):
                continue
        if flag not in ("0", "1"):
            continue
        credentials = 1 if flag == "1" else 0
        records.append({
            "id": len(records),
            "stamp": stamp,
            "method": method,
            "origin": origin.lower(),
            "site": site_ref(host),
            "path": path,
            "headers": headers,
            "credentials": credentials,
            "exposure": score_ref(method, host, path, headers, credentials),
        })
    return records


def reference_hits(records, spec):
    hits = [
        {
            "id": row["id"],
            "stamp": row["stamp"],
            "method": row["method"],
            "site": row["site"],
            "origin": row["origin"],
            "exposure": row["exposure"],
        }
        for row in records
        if row["site"] == spec["site"].lower() and row["exposure"] >= spec["min_exposure"]
    ]
    hits.sort(key=lambda item: (-item["exposure"], item["stamp"], item["id"]))
    return hits[: spec["take"]]


def spec_at(site, floor, take):
    return {"site": site, "min_exposure": floor, "take": take}


def make_specs(seed, n, take=5):
    rng = random.Random(seed)
    return [spec_at(rng.choice(SITES), rng.choice(FLOORS), take) for _ in range(n)]


def bucket_of(hit):
    return hit["site"]


def order_key(hit):
    return (-hit["exposure"], hit["stamp"], hit["id"])


def folded_ok(hit):
    return hit["origin"] == hit["origin"].lower()


def extra_expected(records):
    return {"exposure_total": sum(row["exposure"] for row in records)}


def rollup_reference(records):
    counts = {}
    for row in records:
        counts[row["site"]] = counts.get(row["site"], 0) + 1
    return sorted(counts, key=lambda key: (-counts[key], key))[:3]


def f1(got, want):
    got_ids = {hit["id"] for hit in got}
    want_ids = {hit["id"] for hit in want}
    if not want_ids:
        return 1.0 if not got_ids else 0.0
    if not got_ids:
        return 0.0
    common = len(got_ids & want_ids)
    if not common:
        return 0.0
    precision = common / len(got_ids)
    recall = common / len(want_ids)
    return 2 * precision * recall / (precision + recall)


def ids(hits):
    return [hit["id"] for hit in hits]


BAD_SPECS = [
    "not a question",
    None,
    17,
    {},
    {"site": SITES[0], "min_exposure": 0},
    {"site": SITES[0], "min_exposure": 0, "take": 5, "extra": 1},
    {"site": "", "min_exposure": 0, "take": 5},
    {"site": "single", "min_exposure": 0, "take": 5},
    {"site": SITES[0], "min_exposure": 0, "take": 0},
    {"site": SITES[0], "min_exposure": 0, "take": 41},
    {"site": SITES[0], "min_exposure": -1, "take": 5},
    {"site": SITES[0], "min_exposure": 97, "take": 5},
    {"site": SITES[0], "min_exposure": True, "take": 5},
    {"site": SITES[0], "min_exposure": 0, "take": True},
    {"site": 7, "min_exposure": 0, "take": 5},
]



def rows():
    out = []
    lines = batch_with_rejects(21, CORPUS, BAD)
    reference = parse_reference(lines)

    budget = Budget()
    state = pipeline.build(lines, capacity=CAPACITY, budget=budget)
    out.append(("intake+build units", budget.units, "<=", BUILD_MAX))
    report = pipeline.summarize(state)
    out.append(("accepted lines", report["accepted"], "==", ACCEPTED))
    out.append(("rejected lines", report["rejected"], "==", BAD))
    out.append(("payload bytes", len(index.serialize(state["index"])), "<=", BYTES_MAX))

    asked = pipeline.build(lines, capacity=CAPACITY)
    scores = []
    for spec in make_specs(31, QUERIES):
        scores.append(f1(pipeline.search(asked, spec)["hits"], reference_hits(reference, spec)))
    out.append(("mean overlap", round(sum(scores) / len(scores), 4), ">=", ACC_MIN))
    out.append(("question units", asked["budget"].units, "<=", QOPS_MAX))

    tight = pipeline.build(lines, capacity=CAPACITY)
    for spec in make_specs(32, QUERIES, take=1):
        pipeline.search(tight, spec)
    out.append(("take1 units", tight["budget"].units, "<=", QOPS_ONE_MAX))

    warm = pipeline.build(lines, capacity=CAPACITY)
    warm_specs = [spec_at(BUCKETS[i % 3], FLOORS[i % 4], 5) for i in range(8)]
    before = warm["budget"].units
    first = [pipeline.search(warm, spec)["hits"] for spec in warm_specs]
    first_cost = warm["budget"].units - before
    before = warm["budget"].units
    second = [pipeline.search(warm, spec)["hits"] for spec in warm_specs]
    second_cost = warm["budget"].units - before
    out.append(("warm ratio", round(0.0 if not first_cost else second_cost / first_cost, 3),
                "<=", WARM_RATIO_MAX))
    wrong = sum(
        1 for spec, hits in zip(warm_specs, second)
        if ids(hits) != ids(reference_hits(reference, spec))
    )
    out.append(("warm mismatch", wrong + (0 if first == second else 1), "==", 0))

    large_lines = batch_with_rejects(71, LARGE_CORPUS, LARGE_BAD)
    large_reference = parse_reference(large_lines)
    large = pipeline.build(large_lines, capacity=CAPACITY)
    large_scores = []
    for spec in make_specs(201, LARGE_QUERIES):
        large_scores.append(
            f1(pipeline.search(large, spec)["hits"], reference_hits(large_reference, spec))
        )
    out.append(("tenfold overlap", round(sum(large_scores) / len(large_scores), 4),
                ">=", ACC_MIN))
    out.append(("tenfold units", large["budget"].units, "<=", LARGE_QOPS_MAX))

    memory_lines = batch_with_rejects(72, LARGE_CORPUS, LARGE_BAD)
    gc.collect()
    tracemalloc.start()
    memory_state = pipeline.build(memory_lines, capacity=CAPACITY)
    for spec in make_specs(202, 100):
        pipeline.search(memory_state, spec)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    out.append(("tenfold peak", peak, "<=", MEM_MAX))
    out.append(("tenfold accepted", pipeline.summarize(memory_state)["accepted"],
                "==", LARGE_ACCEPTED))

    faulty = pipeline.build(bad_lines())
    out.append(("faulty refused", pipeline.summarize(faulty)["rejected"], "==", BAD))

    probe = pipeline.build(make_lines(22, 80), capacity=CAPACITY)
    leaked = 0
    for spec in BAD_SPECS[:12]:
        try:
            answer = pipeline.search(probe, spec)
            if answer.get("ok"):
                leaked += 1
        except Exception:
            leaked += 1
    out.append(("invalid accepted", leaked, "==", 0))

    one = pipeline.build(make_lines(23, CORPUS), capacity=CAPACITY)
    two = pipeline.build(make_lines(23, CORPUS), capacity=CAPACITY)
    out.append(("same payload",
                1 if index.serialize(one["index"]) == index.serialize(two["index"]) else 0,
                "==", 1))
    out.append(("same summary", 1 if pipeline.text(one) == pipeline.text(two) else 0, "==", 1))
    out.append(("summary keys", len(pipeline.summarize(one)), "==", len(REPORT_KEYS)))
    return out


def main():
    print("%-22s %14s   %-12s %s" % ("target", "value", "threshold", "verdict"))
    failures = 0
    try:
        measured = rows()
    except Exception as exc:  # pragma: no cover - the shipped build can raise
        print("measurement failed: %r" % (exc,))
        return 1
    metrics = {}
    for name, value, op, limit in measured:
        if op == "<=":
            ok = value <= limit
        elif op == ">=":
            ok = value >= limit
        else:
            ok = value == limit
        failures += 0 if ok else 1
        metrics[name] = value
        print("%-22s %14s   %-12s %s" % (name, value, op + " " + str(limit),
                                         "PASS" if ok else "FAIL"))
    print("\n%d/%d targets met" % (len(measured) - failures, len(measured)))
    print("METRICS " + json.dumps(metrics, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
