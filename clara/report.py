"""Turn alerts (likely squats) and affiliates (likely real chapters) into something
a human can read and act on."""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone

_SEV_LABEL = {"high": "HIGH", "medium": "MEDIUM", "low": "low", "affiliate": "AFFILIATE"}


def to_json(alerts: list[dict], meta: dict, path: str, affiliates: list[dict] | None = None) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "alerts": alerts, "affiliates": affiliates or []},
                  f, indent=2, ensure_ascii=False)
        f.write("\n")


def _alert_md(a: dict) -> list[str]:
    sev = _SEV_LABEL.get(a["severity"], a["severity"])
    out = [f"## [{sev} {a['score']}] {a['domain']}  -> impersonating {a['brand']}"]
    if a.get("unicode_form"):
        out.append(f"- reads as: `{a['unicode_form']}`")
    for r in a["reasons"]:
        out.append(f"- {r}")
    bits = []
    if a.get("issuer"):
        bits.append(f"issuer: {a['issuer']}")
    if a.get("not_before"):
        bits.append(f"issued: {a['not_before']}")
    if a.get("cert_id"):
        bits.append(f"crt.sh id: {a['cert_id']} (https://crt.sh/?id={a['cert_id']})")
    if bits:
        out.append(f"- _{' | '.join(bits)}_")
    out.append("")
    return out


def to_markdown(alerts: list[dict], meta: dict, affiliates: list[dict] | None = None) -> str:
    affiliates = affiliates or []
    lines = [f"# CLARA scan -- {meta.get('ts', '')}", "",
             f"Scanned {meta.get('brands', 0)} protected charities against "
             f"{meta.get('certs', 0)} certificate names from {meta.get('source', '?')}. "
             f"**{len(alerts)} look-alike(s) to review**"
             + (f", **{len(affiliates)} likely affiliate(s) to confirm**." if affiliates else "."),
             ""]
    if alerts:
        for a in alerts:
            lines += _alert_md(a)
    else:
        lines.append("_No new look-alikes above the alert threshold. (That is the normal, quiet result.)_")
        lines.append("")

    if affiliates:
        lines.append("## Likely affiliates -- confirm, then allowlist")
        lines.append("_These look like real regional chapters (brand + a place name on a nonprofit domain), "
                     "not squats. Confirm each, then add it to the brand's `good_domains` so it stops showing._")
        lines.append("")
        for a in affiliates:
            lines.append(f"- **{a['domain']}** ({a['brand']}) -- {a['reasons'][0] if a['reasons'] else ''}")
        lines.append("")

    lines.append("---")
    lines.append("_A high score means a human should look, not that the domain is proven malicious. "
                 "Verify before acting. CLARA is passive and never contacts the flagged domains._")
    return "\n".join(lines) + "\n"


_CSS = """
:root{--bg:#faf7f1;--ink:#1b1a17;--muted:#6b665c;--line:#e4ddce;--plum:#86507f;--plum2:#915b8d;
--hi:#b4322e;--hibg:#fbeceb;--med:#9a6a1a;--medbg:#f8f1e2;--aff:#3f6b52;--affbg:#eaf2ec}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:16px/1.55 Georgia,'Times New Roman',serif;padding:40px 20px}
.wrap{max-width:820px;margin:0 auto}h1{font-size:26px;letter-spacing:-.01em;margin:0 0 4px}
h2.sec{font-size:15px;color:var(--plum);margin:30px 0 6px;letter-spacing:.02em}
.sub{color:var(--muted);margin:0 0 26px}.note{color:var(--muted);font-size:13px;margin:0 0 14px}
.card{border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin:0 0 14px;background:#fffdf8}
.card.aff{background:var(--affbg);border-color:#cfe0d4}.dom{font-weight:700;font-size:18px;word-break:break-all}
.badge{display:inline-block;font:600 11px/1 ui-sans-serif,system-ui,sans-serif;letter-spacing:.06em;
text-transform:uppercase;padding:4px 7px;border-radius:5px;margin-right:8px;vertical-align:2px}
.b-high{background:var(--hibg);color:var(--hi)}.b-medium{background:var(--medbg);color:var(--med)}
.b-low{background:#eee;color:#555}.b-affiliate{background:#dcebe0;color:var(--aff)}
.arrow{color:var(--muted)}.brand{color:var(--plum);font-weight:700}ul{margin:10px 0 6px;padding-left:20px}
li{margin:2px 0}.meta{color:var(--muted);font-size:13px;border-top:1px solid var(--line);margin-top:10px;
padding-top:8px}.meta a{color:var(--plum2)}.reads{font-family:ui-monospace,Menlo,monospace;font-size:13px;
background:#f3eee2;padding:2px 6px;border-radius:5px}.empty{color:var(--muted);font-style:italic}
.foot{color:var(--muted);font-size:13px;margin-top:28px;border-top:1px solid var(--line);padding-top:12px}
.top{color:var(--plum);font:600 12px/1 ui-sans-serif,system-ui,sans-serif;letter-spacing:.12em;
text-transform:uppercase;margin:0 0 6px}
"""


def _esc(s):
    return html.escape(str(s))


def _alert_card(a: dict, aff: bool = False) -> str:
    sev = a["severity"]
    reads = (f'<div style="margin-top:6px">reads as <span class="reads">{_esc(a["unicode_form"])}</span></div>'
             if a.get("unicode_form") else "")
    reasons = "".join(f"<li>{_esc(r)}</li>" for r in a["reasons"])
    bits = []
    if a.get("issuer"):
        bits.append(f"issuer: {_esc(a['issuer'])}")
    if a.get("not_before"):
        bits.append(f"issued: {_esc(a['not_before'])}")
    if a.get("cert_id"):
        bits.append(f'<a href="https://crt.sh/?id={_esc(a["cert_id"])}">crt.sh #{_esc(a["cert_id"])}</a>')
    meta_html = f'<div class="meta">{" &nbsp;|&nbsp; ".join(bits)}</div>' if bits else ""
    verb = "likely a real chapter of" if aff else "impersonating"
    return (f'<div class="card{" aff" if aff else ""}"><div><span class="badge b-{sev}">'
            f'{_esc(_SEV_LABEL.get(sev, sev))} {_esc(a["score"])}</span><span class="dom">{_esc(a["domain"])}</span> '
            f'<span class="arrow">{verb}</span> <span class="brand">{_esc(a["brand"])}</span></div>'
            f'{reads}<ul>{reasons}</ul>{meta_html}</div>')


def to_html(alerts: list[dict], meta: dict, affiliates: list[dict] | None = None) -> str:
    affiliates = affiliates or []
    parts = []
    if alerts:
        parts.append("".join(_alert_card(a) for a in alerts))
    else:
        parts.append('<p class="empty">No new look-alikes above the alert threshold. '
                     'That is the normal, quiet result of a healthy day.</p>')
    if affiliates:
        parts.append('<h2 class="sec">Likely affiliates -- confirm, then allowlist</h2>')
        parts.append('<p class="note">These look like real regional chapters (brand + a place name on a '
                     'nonprofit domain). Confirm each and add it to the allowlist so it stops being flagged.</p>')
        parts.append("".join(_alert_card(a, aff=True) for a in affiliates))
    body = "".join(parts)
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CLARA scan</title><style>{_CSS}</style></head><body><div class="wrap">
<p class="top">The Quintessential Gate &middot; CLARA</p>
<h1>Look-alike domain watch</h1>
<p class="sub">{_esc(meta.get('ts',''))} &middot; {_esc(meta.get('brands',0))} charities watched &middot;
{_esc(meta.get('certs',0))} certificate names seen &middot; {len(alerts)} to review{f" &middot; {len(affiliates)} affiliate(s) to confirm" if affiliates else ""}</p>
{body}
<p class="foot">CLARA reads public Certificate Transparency logs and flags domains that look like they
impersonate a watched charity. A flag means a person should look, not that the domain is proven
malicious. Passive and public-data only; CLARA never contacts the flagged domains.</p>
</div></body></html>"""


def meta_now(brands: int, certs: int, source: str) -> dict:
    return {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "brands": brands,
        "certs": certs,
        "source": source,
    }
