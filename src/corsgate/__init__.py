"""Cross-origin request triage.

Stages pass plain dicts.  These shapes are the frozen contract:

    Record = {"id": int, "stamp": int, "method": str, "origin": str,
              "site": str, "path": str, "headers": list[str],
              "credentials": int, "exposure": int}
    Hit    = {"id": int, "stamp": int, "method": str, "site": str,
              "origin": str, "exposure": int}
    Spec   = {"site": str, "min_exposure": int, "take": int}

``site`` is the registrable pair of labels an origin host ends with; an origin
given as a bare dotted quad files under ``literal.ip``.  ``exposure`` grows with
the verb, the sensitive headers a request asks to read, a credential flag, a
bare quad origin and a root path.

Every stage charges abstract units for the items it touches.  A caller may hand
in a :class:`Budget`; without one the stage charges a throw-away Budget, so
accounting never survives a call and two runs of the same batch read the same.
"""

from __future__ import annotations

__all__ = ["Budget", "SENSITIVE", "__version__"]

__version__ = "1"

SENSITIVE = ("authorization", "cookie", "x-api-key", "x-csrf-token")


class Budget:
    """Accumulates abstract work units for the stages that touch items."""

    __slots__ = ("units",)

    def __init__(self):
        self.units = 0

    def spend(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.units += amount

    def clear(self):
        self.units = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Budget(units=%d)" % self.units
