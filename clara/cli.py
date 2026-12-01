"""CLARA command line. Run `python -m clara --help`."""
from __future__ import annotations

import argparse
import os
import sqlite3
import sys
from datetime import datetime, timezone

from .confusable import ALERT_THRESHOLD, Brand
from .monitor import run_scan
from .report import meta_now, to_html, to_json, to_markdown
from .sources import CrtShSource, FixtureSource
from .store import Store
from .watchlist import brand_from_domain, load_brands, load_keywords, save_brands

_HOME = os.path.expanduser("~/tqg/clara")
_DEF_DB = os.path.join(_HOME, "clara.db")
_DEF_OUT = os.path.join(_HOME, "out")


def _filter_brands(brands: list[Brand], names: list[str] | None, limit: int | None) -> list[Brand]:
    if names:
        wanted = [n.lower() for n in names]
        brands = [b for b in brands if any(w in b.name.lower() or w in b.token for w in wanted)]
    if limit:
        brands = brands[:limit]
    return brands


def cmd_scan(args) -> int:
    brands = _filter_brands(load_brands(args.watchlist), args.brand, args.limit)
    if not brands:
        print("No brands matched. Try `python -m clara brands`.", file=sys.stderr)
        return 2
    keywords = load_keywords(args.keywords)

    if args.source == "fixture":
        if not args.fixture:
            print("--source fixture needs --fixture PATH", file=sys.stderr)
            return 2
        source = FixtureSource(args.fixture)
        source_name = f"fixture:{os.path.basename(args.fixture)}"
    else:
        source = CrtShSource(timeout=args.timeout, wildcard=not args.no_wildcard)
        source_name = "crt.sh"

    store = Store(args.db)
    print(f"CLARA scanning {len(brands)} charities via {source_name} "
          f"(alert >= {args.min_score}) ...")
    result = run_scan(source, brands, keywords, store, min_score=args.min_score,
                      source_name=source_name, remember_subthreshold=args.remember_all)
    alerts, affiliates = result["alerts"], result["affiliates"]
    meta = meta_now(len(brands), store.db.execute(
        "SELECT certs FROM runs ORDER BY id DESC LIMIT 1").fetchone()[0], source_name)
    store.close()

    os.makedirs(args.out, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    jpath = os.path.join(args.out, f"clara-{stamp}.json")
    to_json(alerts, meta, jpath, affiliates)
    md = to_markdown(alerts, meta, affiliates)
    mpath = os.path.join(args.out, f"clara-{stamp}.md")
    with open(mpath, "w", encoding="utf-8") as f:
        f.write(md)
    outputs = [jpath, mpath]
    if args.html:
        hpath = os.path.join(args.out, f"clara-{stamp}.html")
        with open(hpath, "w", encoding="utf-8") as f:
            f.write(to_html(alerts, meta, affiliates))
        outputs.append(hpath)

    print()
    print(md)
    print("written: " + "  ".join(outputs))
    return 0


def cmd_brands(args) -> int:
    brands = load_brands(args.watchlist)
    print(f"{len(brands)} protected charities:\n")
    for b in brands:
        flags = " [strict]" if b.strict else ""
        print(f"  {b.token:<24} {b.name}{flags}")
        print(f"  {'':24} good: {', '.join(sorted(b.good_domains))}")
    return 0


def cmd_add_brand(args) -> int:
    brands = load_brands(args.watchlist)
    if any(b.token == args.token.lower() for b in brands):
        print(f"token '{args.token}' already present.", file=sys.stderr)
        return 2
    brands.append(Brand(
        name=args.name, token=args.token.lower(),
        good_domains={d.lower() for d in (args.good or [])},
        aliases=[a.lower() for a in (args.alias or [])],
        strict=args.strict,
    ))
    save_brands(brands, args.watchlist)
    print(f"added {args.name} ({args.token}); {len(brands)} brands now watched.")
    return 0


def cmd_allow(args) -> int:
    """Add a confirmed domain to a brand's allowlist (good_domains) so CLARA
    stops flagging it -- the follow-up to an 'affiliate to confirm' result."""
    brands = load_brands(args.watchlist)
    key = args.brand.lower()
    match = next((b for b in brands if b.token == key or key in b.name.lower()), None)
    if not match:
        print(f"no brand matching '{args.brand}'. Try `python -m clara brands`.", file=sys.stderr)
        return 2
    for d in args.domain:
        match.good_domains.add(d.lower())
    save_brands(brands, args.watchlist)
    print(f"allowlisted {', '.join(args.domain)} for {match.name}; "
          f"{len(match.good_domains)} good domain(s) now.")
    return 0


def cmd_import_tqg(args) -> int:
    """Seed brands from the TQG study DB (the charities you already measured)."""
    if not os.path.exists(args.tqg_db):
        print(f"not found: {args.tqg_db}", file=sys.stderr)
        return 2
    db = sqlite3.connect(args.tqg_db)
    db.row_factory = sqlite3.Row
    cols = {r[1] for r in db.execute("PRAGMA table_info(orgs)")}
    name_col = next((c for c in ("name", "org_name", "orgname", "legal_name") if c in cols), None)
    key_col = next((c for c in ("ein", "id") if c in cols), None)
    if not key_col:
        print("couldn't find an EIN/id column in orgs.", file=sys.stderr)
        return 2
    sel_name = name_col or f"'org ' || o.{key_col}"
    q = (f"SELECT {sel_name} AS nm, w.domain AS domain "
         f"FROM orgs o JOIN websites w ON o.{key_col}=w.ein "
         f"WHERE w.domain IS NOT NULL AND w.domain<>'' LIMIT ?")
    try:
        rows = db.execute(q, (args.limit,)).fetchall()
    except Exception as e:  # noqa: BLE001
        print(f"query failed (schema differs): {e}", file=sys.stderr)
        return 2
    existing = load_brands(args.watchlist)
    have = {b.token for b in existing}
    added = 0
    for r in rows:
        b = brand_from_domain(r["nm"], r["domain"])
        if len(b.token) < 4 or b.token in have:
            continue
        existing.append(b)
        have.add(b.token)
        added += 1
    save_brands(existing, args.watchlist)
    print(f"imported {added} charities from {args.tqg_db}; {len(existing)} now watched.")
    return 0


def cmd_list_alerts(args) -> int:
    store = Store(args.db)
    alerts = store.recent_alerts(limit=args.limit, min_severity=args.min_severity)
    store.close()
    meta = {"ts": "recent alerts", "brands": "-", "certs": "-", "source": args.db}
    print(to_markdown(alerts, meta))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="clara",
        description="CLARA -- Certificate-Log Alerting for Registrant Abuse. "
                    "Watches public Certificate Transparency logs for domains impersonating charities.")
    p.add_argument("--watchlist", default=None, help="path to watchlist.json")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="query CT logs and report new look-alikes")
    s.add_argument("--source", choices=["crtsh", "fixture"], default="crtsh")
    s.add_argument("--fixture", help="path to a crt.sh-shaped JSON fixture")
    s.add_argument("--brand", action="append", help="limit to brands matching this (repeatable)")
    s.add_argument("--limit", type=int, help="cap number of brands scanned")
    s.add_argument("--min-score", type=int, default=ALERT_THRESHOLD)
    s.add_argument("--db", default=_DEF_DB)
    s.add_argument("--out", default=_DEF_OUT)
    s.add_argument("--html", action="store_true", help="also write a styled HTML report")
    s.add_argument("--no-wildcard", action="store_true", help="exact crt.sh match (less noise)")
    s.add_argument("--keywords", default=None, help="path to keywords.json")
    s.add_argument("--timeout", type=float, default=30.0)
    s.add_argument("--remember-all", action="store_true",
                   help="also persist sub-threshold candidates")
    s.set_defaults(func=cmd_scan)

    b = sub.add_parser("brands", help="list the watched charities")
    b.set_defaults(func=cmd_brands)

    a = sub.add_parser("add-brand", help="add a charity to the watchlist")
    a.add_argument("--name", required=True)
    a.add_argument("--token", required=True, help="distinctive brand label, e.g. redcross")
    a.add_argument("--good", action="append", help="a real domain of the charity (repeatable)")
    a.add_argument("--alias", action="append", help="extra brand token (repeatable)")
    a.add_argument("--strict", action="store_true")
    a.set_defaults(func=cmd_add_brand)

    al = sub.add_parser("allow", help="allowlist a confirmed domain for a brand (stops flagging it)")
    al.add_argument("--brand", required=True, help="brand name or token, e.g. redcross")
    al.add_argument("--domain", action="append", required=True, help="domain to trust (repeatable)")
    al.set_defaults(func=cmd_allow)

    i = sub.add_parser("import-tqg", help="seed brands from the TQG study DB")
    i.add_argument("--tqg-db", default=os.path.expanduser("~/tqg/study/data/tqg.db"))
    i.add_argument("--limit", type=int, default=50)
    i.set_defaults(func=cmd_import_tqg)

    la = sub.add_parser("list-alerts", help="show remembered alerts")
    la.add_argument("--db", default=_DEF_DB)
    la.add_argument("--limit", type=int, default=100)
    la.add_argument("--min-severity", choices=["low", "medium", "high"], default="medium")
    la.set_defaults(func=cmd_list_alerts)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
