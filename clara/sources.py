"""
Where certificates come from.

Default source is crt.sh, Rob Stradling's public search site (run by Sectigo) for
the Certificate Transparency logs. It is a free, public service, so CLARA is a
polite client: one query per brand per run, a real timeout, backoff on error,
and a generic User-Agent that carries no personal data.

A FixtureSource reads a saved crt.sh-shaped JSON file so the whole pipeline can
be exercised and tested offline, with no dependence on a third party being up.

Everything here is read-only and passive: CLARA reads public logs. It never
connects to, probes, or fetches the suspicious domains themselves.
"""
from __future__ import annotations

import json
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass

# Generic client identity -- no user name, email, or project-private detail.
_UA = "CLARA-CT-Monitor/0.1 (+https://thequintessentialgate.vercel.app)"
_CRTSH = "https://crt.sh/?q={q}&output=json"


@dataclass
class Cert:
    cert_id: int
    domain: str
    common_name: str
    issuer: str
    not_before: str
    query: str

    def key(self) -> tuple[int, str]:
        return (self.cert_id, self.domain)


def _expand_rows(rows: list[dict], query: str) -> list[Cert]:
    """Turn crt.sh rows into one Cert per (cert, SAN domain), de-duplicated."""
    out: list[Cert] = []
    seen: set[tuple[int, str]] = set()
    for r in rows:
        cid = int(r.get("id") or 0)
        issuer = (r.get("issuer_name") or "").strip()
        cn = (r.get("common_name") or "").strip()
        nb = (r.get("not_before") or "").strip()
        names = (r.get("name_value") or cn or "").replace("\r", "\n")
        for raw in names.split("\n"):
            dom = raw.strip().lower()
            if not dom or dom.startswith("*.*"):
                continue
            k = (cid, dom)
            if k in seen:
                continue
            seen.add(k)
            out.append(Cert(cid, dom, cn, issuer, nb, query))
    return out


def _http_json(url: str, timeout: float, retries: int):
    last = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": _UA, "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", "replace").strip()
            if not body:
                return []
            return json.loads(body)
        except Exception as e:  # noqa: BLE001 -- crt.sh 502s/timeouts are routine; back off
            last = e
            if attempt < retries - 1:
                time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"crt.sh query failed after {retries} tries: {last}")


class CrtShSource:
    def __init__(self, timeout: float = 30.0, retries: int = 3, wildcard: bool = True,
                 pause: float = 1.0, cap: int = 2000):
        self.timeout = timeout
        self.retries = retries
        self.wildcard = wildcard
        self.pause = pause          # politeness sleep between brand queries
        self.cap = cap              # client-side safety cap on rows per query

    def fetch(self, token: str) -> list[Cert]:
        term = f"%{token}%" if self.wildcard else token
        url = _CRTSH.format(q=urllib.parse.quote(term))
        rows = _http_json(url, self.timeout, self.retries)
        if isinstance(rows, dict):   # crt.sh returns {} for no matches sometimes
            rows = []
        if len(rows) > self.cap:
            rows = rows[: self.cap]
        certs = _expand_rows(rows, token)
        if self.pause:
            time.sleep(self.pause)
        return certs


class FixtureSource:
    """
    Offline source. The fixture file is either:
      - a flat list of crt.sh rows (used for every token), or
      - an object {token: [rows...]} keyed by brand token.
    """
    def __init__(self, path: str):
        with open(path, encoding="utf-8") as f:
            self.doc = json.load(f)

    def fetch(self, token: str) -> list[Cert]:
        if isinstance(self.doc, dict):
            rows = self.doc.get(token, self.doc.get("_all", []))
        else:
            rows = self.doc
        return _expand_rows(rows, token)
