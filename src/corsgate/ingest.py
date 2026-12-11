"""Intake for cross-origin request records.

One line carries six facts between semicolons:
``stamp;method;origin;path;headers;credentials``.  The stamp is epoch seconds
with ten digits, the method is one of the verbs a browser may send, the origin
is an http or https origin with an optional port, the path starts at the root,
the header list is a dash when empty and otherwise comma separated, and the
credential flag is a single bit.

The gateway writes out its buffer when it rotates, so a line is taken whole or
refused under the code of the first rule it broke.  Method and origin are
folded on the way in, because browsers disagree about case and nothing
downstream should have to remember that.
"""

from __future__ import annotations

import re

from . import Budget

STAMP_LO = 1600000000
STAMP_HI = 1900000000
STAMP_DIGITS = 10
PATH_MAX = 120
HEADERS_MAX = 8
EXPOSURE_MAX = 96
METHODS = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")
SENSITIVE = ("authorization", "cookie", "x-api-key", "x-csrf-token")
METHOD_WEIGHT = {"GET": 0, "HEAD": 0, "OPTIONS": 2, "POST": 12, "PUT": 16,
                 "PATCH": 16, "DELETE": 18}

_LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
_HOST = re.compile(r"^%s(?:\.%s)+$" % (_LABEL, _LABEL))
_QUAD = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
_HEADER = re.compile(r"^[a-z0-9-]{1,32}$")


def _quad(text):
    found = _QUAD.match(text)
    if not found:
        return False
    return all(int(part) <= 255 for part in found.groups())


def split_origin(origin):
    """Return ``(host, port)`` for an origin, or ``None`` when it is not one."""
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


def site_of(host):
    """The registrable bucket one origin host files under."""
    if _quad(host):
        return "literal.ip"
    return ".".join(host.split(".")[-2:])


def score_of(method, host, path, headers, credentials):
    """Exposure of one cross-origin request on an integer scale.

    The verb carries the first block, every sensitive header the request asks
    to read adds a step, a credential flag and a bare quad add more, and a root
    path adds a little; the sum stays under the ceiling a question may name.
    """
    sensitive = 0
    for name in headers:
        if name in SENSITIVE:
            sensitive += 1
    return (
        METHOD_WEIGHT.get(method, 0)
        + 8 * sensitive
        + (6 if path == "/" else 0)
        + (15 if credentials else 0)
        + (12 if _quad(host) else 0)
    )


def parse(lines, budget=None):
    """Split raw lines into records; returns ``(records, reasons)``."""
    budget = budget if budget is not None else Budget()
    records = []
    reasons = {}

    def refuse(code):
        reasons[code] = reasons.get(code, 0) + 1

    for line in lines:
        budget.spend(1)
        parts = line.strip().split(";")
        if len(parts) != 6:
            refuse("bad_fields")
            continue
        stamp_text, method, origin, path, header_text, flag = parts
        if len(stamp_text) != STAMP_DIGITS or not stamp_text.isdigit():
            refuse("bad_stamp")
            continue
        stamp = int(stamp_text)
        if not STAMP_LO <= stamp <= STAMP_HI:
            refuse("bad_stamp")
            continue
        method = method.upper()
        if method not in METHODS:
            refuse("bad_method")
            continue
        split = split_origin(origin)
        if split is None:
            refuse("bad_origin")
            continue
        host, port = split
        if not (_HOST.match(host) or _quad(host)):
            refuse("bad_origin")
            continue
        if len(path) > PATH_MAX or not path.startswith("/") or " " in path:
            refuse("bad_path")
            continue
        if header_text == "-":
            headers = []
        else:
            headers = header_text.lower().split(",")
            if len(headers) > HEADERS_MAX:
                refuse("bad_headers")
                continue
            broken = False
            for name in headers:
                if not _HEADER.match(name):
                    broken = True
                    break
            if broken:
                refuse("bad_headers")
                continue
        if flag not in ("0", "1"):
            refuse("bad_credentials")
            continue
        credentials = 1 if flag == "1" else 0
        budget.spend(1)
        records.append({
            "id": len(records),
            "stamp": stamp,
            "method": method,
            "origin": origin.lower(),
            "site": site_of(host),
            "path": path,
            "headers": headers,
            "credentials": credentials,
            "exposure": score_of(method, host, path, headers, credentials),
        })
    return records, reasons
