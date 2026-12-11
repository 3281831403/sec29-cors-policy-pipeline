"""Public checks for sec29-cors-policy-pipeline.

The batch below is generated deterministically, so a failure is reproducible.
Nothing here measures a budget; it pins the contract the counted targets rest
on: what a batch reports about itself, what a hit looks like, how the floor
narrows a bucket, and that a broken line never reaches the payload.
"""

from __future__ import annotations

import json

from corsgate import pipeline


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



def test_batch_reports_clean_and_broken_lines():
    lines = make_lines(11, 46) + bad_lines()
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 46
    assert report["rejected"] == len(bad_lines())
    assert report["records"] == 46
    assert sum(report["reject_reasons"].values()) == len(bad_lines())


def test_hit_shape_and_ranking():
    lines = make_lines(12, 104) + bad_lines()
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["rejected"] == len(bad_lines())
    spec = spec_at(BUCKETS[0], 0, 5)
    answer = pipeline.search(state, spec)
    assert answer["ok"] is True
    hits = answer["hits"]
    assert isinstance(hits, list)
    assert 0 < len(hits) <= 5
    for hit in hits:
        assert set(hit) == HIT_KEYS
        assert isinstance(hit["id"], int) and not isinstance(hit["id"], bool)
        assert isinstance(hit["stamp"], int)
        assert isinstance(hit[VALUE_KEY], int)
        assert bucket_of(hit) == BUCKETS[0]
    order = [order_key(hit) for hit in hits]
    assert order == sorted(order)


def test_bucket_selection_and_order():
    lines = make_lines(13, 152) + bad_lines()
    reference = parse_reference(lines)
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 152
    assert report["records"] == 152
    spec = spec_at(BUCKETS[1], FLOORS[0], 8)
    got = [hit["id"] for hit in pipeline.search(state, spec)["hits"]]
    want = [hit["id"] for hit in reference_hits(reference, spec)]
    assert got
    assert got == want
    assert all(hit[VALUE_KEY] >= FLOORS[0] for hit in pipeline.search(state, spec)["hits"])


def test_broken_lines_stay_out_of_the_payload():
    good = make_lines(14, 24)
    lines = good[:12] + bad_lines() + good[12:]
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 24
    assert report["rejected"] == len(bad_lines())
    assert report["records"] == 24


def test_summary_column_set():
    lines = make_lines(15, 40)
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert set(report) == REPORT_KEYS
    assert report["version"] == "1"
    assert report["accepted"] == 40
    top = report[TOP_KEY] if TOP_KEY else []
    assert isinstance(top, list)
    assert len(top) <= 3
    rendered = pipeline.text(state)
    assert json.loads(rendered)["accepted"] == 40
