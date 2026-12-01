"""Load and persist the protected-charity watchlist and keyword lexicon."""
from __future__ import annotations

import json
import os

from .confusable import Brand, DEFAULT_KEYWORDS, registrable

_DATA = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data")
WATCHLIST = os.path.join(_DATA, "watchlist.json")
KEYWORDS = os.path.join(_DATA, "keywords.json")


def load_brands(path: str | None = None) -> list[Brand]:
    with open(path or WATCHLIST, encoding="utf-8") as f:
        doc = json.load(f)
    return [Brand.from_dict(b) for b in doc.get("brands", [])]


def load_keywords(path: str | None = None) -> list[str]:
    p = path or KEYWORDS
    if not os.path.exists(p):
        return DEFAULT_KEYWORDS
    with open(p, encoding="utf-8") as f:
        return json.load(f).get("keywords", DEFAULT_KEYWORDS)


def save_brands(brands: list[Brand], path: str | None = None) -> None:
    p = path or WATCHLIST
    out = {"_comment": "Protected charities for CLARA. Edited via `clara add-brand` or by hand.",
           "brands": []}
    for b in brands:
        d = {"name": b.name, "token": b.token, "good_domains": sorted(b.good_domains)}
        if b.aliases:
            d["aliases"] = b.aliases
        if b.strict:
            d["strict"] = True
        if b.note:
            d["note"] = b.note
        out["brands"].append(d)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)
        f.write("\n")


def brand_from_domain(name: str, domain: str) -> Brand:
    """Derive a watchlist entry from a charity's own domain."""
    reg = registrable(domain)
    token = reg.split(".")[0] if reg else domain
    return Brand(
        name=name or reg,
        token=token,
        good_domains={reg},
        strict=len(token) < 5,
        note="imported from domain",
    )
