"""Orchestration: query the source per brand, score, de-duplicate, emit new alerts."""
from __future__ import annotations

from .confusable import ALERT_THRESHOLD, score_candidate, Brand
from .store import Store


def _row(c, b, m) -> dict:
    return {
        "cert_id": c.cert_id,
        "domain": m.domain,
        "brand": b.name,
        "token": b.token,
        "score": m.score,
        "severity": m.severity,
        "reasons": m.reasons,
        "issuer": c.issuer,
        "not_before": c.not_before,
        "common_name": c.common_name,
        "unicode_form": m.unicode_form,
    }


def run_scan(source, brands: list[Brand], keywords, store: Store,
             min_score: int = ALERT_THRESHOLD, source_name: str = "crtsh",
             remember_subthreshold: bool = False, log=print) -> dict:
    """Returns {'alerts': [...], 'affiliates': [...]}. Alerts are likely squats
    to review; affiliates are likely legitimate chapters to confirm + allowlist."""
    alert_cands: list[dict] = []
    affil_cands: list[dict] = []
    total_certs = 0

    for b in brands:
        try:
            certs = source.fetch(b.token)
        except Exception as e:  # noqa: BLE001
            log(f"  ! {b.name}: source error ({e})")
            continue
        total_certs += len(certs)
        hits = 0
        for c in certs:
            if store.is_seen(c.cert_id, c.domain):
                continue
            m = score_candidate(c.domain, b, keywords)
            if m.known_good:
                continue
            if m.affiliate:
                affil_cands.append(_row(c, b, m))
            elif m.score >= min_score:
                alert_cands.append(_row(c, b, m))
                hits += 1
            elif remember_subthreshold and m.score > 0:
                store.mark_seen(c.cert_id, m.domain, b.name, m.score, m.severity,
                                m.reasons, issuer=c.issuer, not_before=c.not_before,
                                unicode_form=m.unicode_form)
        if hits:
            log(f"  - {b.name}: {hits} new look-alike(s) in {len(certs)} cert names")

    def _collapse_www(cands):
        present = {(a["cert_id"], a["domain"]) for a in cands}
        return [a for a in cands
                if not (a["domain"].startswith("www.")
                        and (a["cert_id"], a["domain"][4:]) in present)]

    alerts = _collapse_www(alert_cands)
    affiliates = _collapse_www(affil_cands)
    kept = {(a["cert_id"], a["domain"]) for a in alerts} | {(a["cert_id"], a["domain"]) for a in affiliates}

    # Record what we're reporting; remember the collapsed duplicates too.
    for a in alerts:
        store.record_alert(a)
    for a in affiliates:
        store.mark_seen(a["cert_id"], a["domain"], a["brand"], a["score"], a["severity"],
                        a["reasons"], issuer=a["issuer"], not_before=a["not_before"],
                        unicode_form=a["unicode_form"])
    for a in alert_cands + affil_cands:
        if (a["cert_id"], a["domain"]) not in kept:
            store.mark_seen(a["cert_id"], a["domain"], a["brand"], a["score"], a["severity"],
                            a["reasons"], issuer=a["issuer"], not_before=a["not_before"],
                            unicode_form=a["unicode_form"])

    store.record_run(len(brands), total_certs, len(alerts), source_name)
    alerts.sort(key=lambda a: a["score"], reverse=True)
    affiliates.sort(key=lambda a: a["domain"])
    return {"alerts": alerts, "affiliates": affiliates}
