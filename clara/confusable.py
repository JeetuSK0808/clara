"""
confusable.py -- the scoring brain of CLARA.

Given a domain pulled from a Certificate Transparency log and a protected
charity "brand", decide how much the domain looks like an attempt to
impersonate that charity, and explain *why* in plain language.

Design goals:
  - Pure, dependency-free, deterministic, unit-testable.
  - Explainable: every score comes with human-readable reasons. A tool that
    cannot say *why* it fired is a tool that cries wolf, and a charity-facing
    alert that can't be explained is worse than no alert.
  - Conservative: the charity's own certificates must never alert. False
    positives destroy trust faster than a few misses.

Nothing here touches the network. Nothing here makes an accusation: a high
score means "a human should look at this", not "this is a scam".
"""
from __future__ import annotations

import unicodedata
from dataclasses import dataclass, field

# A tiny public-suffix subset. Charities live overwhelmingly on .org/.com/.net,
# with a long tail of country domains. This is a best-effort eTLD+1 and is
# documented as a known limitation, not a full PSL implementation.
_MULTI_SUFFIX = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk",
    "com.au", "org.au", "net.au", "asn.au",
    "co.nz", "org.nz", "co.za", "org.za",
    "com.br", "org.br", "or.jp", "ne.jp",
    "org.in", "co.in", "org.ca",
}

# Cross-script and leetspeak confusables mapped to their ASCII skeleton. NFKD
# normalisation below already folds accented Latin (redcróss -> redcross), so
# this map only needs the characters NFKD leaves alone: Cyrillic/Greek
# lookalikes and digit/symbol substitutions.
_CONFUSABLE = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "6": "g", "7": "t",
    "8": "b", "9": "g", "$": "s", "@": "a", "!": "i", "|": "l",
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "х": "x", "у": "y", "і": "i", "ѕ": "s", "ԁ": "d",
    "м": "m", "н": "h", "г": "r", "т": "t", "в": "b",
    "к": "k", "ж": "x",
    # Greek
    "α": "a", "ο": "o", "ρ": "p", "υ": "u", "ν": "v",
    "κ": "k", "ι": "i", "τ": "t", "χ": "x",
}

# Keywords that, combined with a brand name, signal donor-fraud framing
# ("give to the real charity here"). Loaded from data/keywords.json at runtime;
# this is only the fallback if that file is missing.
DEFAULT_KEYWORDS = [
    "donate", "donation", "give", "giving", "gift", "fund", "funds", "fundraiser",
    "relief", "charity", "foundation", "support", "help", "aid", "emergency",
    "secure", "verify", "verified", "account", "login", "signin", "portal",
    "payment", "pay", "billing", "gateway", "official", "online", "app",
    "appeal", "campaign", "crisis", "rescue", "save", "contribute", "pledge",
]


def normalize_domain(domain: str) -> str:
    """Lowercase, strip trailing dot and a leading wildcard label."""
    d = (domain or "").strip().lower().rstrip(".")
    if d.startswith("*."):
        d = d[2:]
    return d


def labels(domain: str) -> list[str]:
    d = normalize_domain(domain)
    return [p for p in d.split(".") if p]


def registrable(domain: str) -> str:
    """Best-effort eTLD+1 (e.g. mail.redcross.org -> redcross.org)."""
    labs = labels(domain)
    if len(labs) <= 2:
        return ".".join(labs)
    last2 = ".".join(labs[-2:])
    if last2 in _MULTI_SUFFIX:
        return ".".join(labs[-3:])
    return last2


def puny_decode(label: str) -> str:
    """Decode a single xn-- label to its Unicode form; pass others through."""
    if not label.startswith("xn--"):
        return label
    try:
        return label.encode("ascii").decode("idna")
    except Exception:
        return label


def skeleton(text: str) -> str:
    """
    Reduce a string to a confusable 'skeleton': strip accents via NFKD, drop
    combining marks, then map cross-script/leetspeak lookalikes to ASCII.
    'redcrоѕѕ' (Cyrillic) and 'redcr0ss' both skeletonise to 'redcross'.
    """
    nfkd = unicodedata.normalize("NFKD", text)
    stripped = "".join(c for c in nfkd if not unicodedata.combining(c))
    return "".join(_CONFUSABLE.get(c, c) for c in stripped.lower())


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


# Place names that, attached to a brand, usually mark a legitimate local chapter
# (American Red Cross of Alabama -> redcrossal.org), not a squat. Full state
# names (no spaces), two-letter abbreviations, territories, and region words.
_GEO = {
    "alabama", "alaska", "arizona", "arkansas", "california", "colorado",
    "connecticut", "delaware", "florida", "georgia", "hawaii", "idaho",
    "illinois", "indiana", "iowa", "kansas", "kentucky", "louisiana", "maine",
    "maryland", "massachusetts", "michigan", "minnesota", "mississippi",
    "missouri", "montana", "nebraska", "nevada", "newhampshire", "newjersey",
    "newmexico", "newyork", "northcarolina", "northdakota", "ohio", "oklahoma",
    "oregon", "pennsylvania", "rhodeisland", "southcarolina", "southdakota",
    "tennessee", "texas", "utah", "vermont", "virginia", "washington",
    "westvirginia", "wisconsin", "wyoming",
    "al", "ak", "az", "ar", "ca", "co", "ct", "de", "fl", "ga", "hi", "id",
    "il", "in", "ia", "ks", "ky", "la", "me", "md", "ma", "mi", "mn", "ms",
    "mo", "mt", "ne", "nv", "nh", "nj", "nm", "ny", "nc", "nd", "oh", "ok",
    "pa", "ri", "sc", "sd", "tn", "tx", "ut", "vt", "va", "wa", "wv", "wi", "wy",
    "dc", "pr", "puertorico", "guam", "usa", "america", "national",
    "washingtondc", "socal", "norcal", "tristate", "chapter", "region", "county",
}
_GEO_PREFIXES = ("greater", "metro", "north", "south", "east", "west",
                 "central", "tri", "bay", "socal", "norcal")


def sld_parts(domain: str) -> tuple[str, str, str]:
    """Split into (registered label, public suffix, subdomain). For
    support.redcrossal.org -> ('redcrossal', 'org', 'support')."""
    reg = registrable(domain)
    rl = reg.split(".") if reg else []
    sld_label = rl[0] if rl else ""
    suffix = ".".join(rl[1:]) if len(rl) > 1 else ""
    labs = labels(domain)
    n = len(rl)
    sub = ".".join(labs[:-n]) if n and len(labs) > n else ""
    return sld_label, suffix, sub


def affiliate_remainder(sld_label: str, token: str) -> str | None:
    """If the brand token is a clean prefix/suffix of the registered label,
    return the leftover part (the candidate place name); else None."""
    if not sld_label or token not in sld_label:
        return None
    if sld_label.startswith(token):
        rem = sld_label[len(token):]
    elif sld_label.endswith(token):
        rem = sld_label[: -len(token)]
    else:
        return None  # token buried in the middle is not a clean chapter shape
    return rem.strip("-._")


def is_geo(s: str) -> bool:
    s = s.lower().strip("-._")
    if not s:
        return False
    if s in _GEO:
        return True
    return any(s.startswith(p) and len(s) > len(p) for p in _GEO_PREFIXES)


@dataclass
class Brand:
    """A protected charity."""
    name: str
    token: str                       # the brand label to match, e.g. "redcross"
    good_domains: set[str] = field(default_factory=set)  # real domains (never alert)
    aliases: list[str] = field(default_factory=list)     # extra tokens, e.g. "redcrossblood"
    strict: bool = False             # generic/short token -> require strong evidence
    note: str = ""

    def tokens(self) -> list[str]:
        out = [self.token] + list(self.aliases)
        return [t.lower() for t in out if t]

    @classmethod
    def from_dict(cls, d: dict) -> "Brand":
        return cls(
            name=d["name"],
            token=d["token"].lower(),
            good_domains={x.lower() for x in d.get("good_domains", [])},
            aliases=[a.lower() for a in d.get("aliases", [])],
            strict=bool(d.get("strict", False)),
            note=d.get("note", ""),
        )


# Weights for each signal (points, before capping at 100).
W = {
    "homoglyph": 60,    # brand appears only after de-confusing (Cyrillic/leet) -> classic phishing
    "combosquat": 50,   # brand + a fraud keyword in the registered domain name
    "combosquat_weak": 15,  # fraud keyword only in a subdomain (legit sites have those too)
    "typo1": 42,        # one edit away from the brand label
    "typo2": 24,        # two edits away
    "alt_exact": 45,    # exact brand label on a registrable the charity doesn't own
    "substring": 30,    # brand label embedded in a larger label (redcross-usa)
    "keyword_only": 8,  # a fraud keyword is present (weak on its own)
    "idn_penalty": 12,  # the domain uses an IDN/xn-- label at all (mild extra suspicion)
}

ALERT_THRESHOLD = 40   # >= this emits an alert
HIGH_THRESHOLD = 60    # >= this is "high" severity


@dataclass
class Match:
    domain: str
    brand: str
    score: int
    severity: str           # "none" | "low" | "medium" | "high"
    reasons: list[str]
    known_good: bool = False
    unicode_form: str = ""  # de-punycoded form, if different from domain
    affiliate: bool = False  # looks like a legitimate regional chapter, not a squat


def score_candidate(domain: str, brand: Brand, keywords: list[str] | None = None) -> Match:
    kws = [k.lower() for k in (keywords or DEFAULT_KEYWORDS)]
    dn = normalize_domain(domain)
    labs = labels(dn)
    if not labs:
        return Match(domain, brand.name, 0, "none", [])

    # The charity's own domain must never alert.
    if registrable(dn) in brand.good_domains or dn in brand.good_domains:
        return Match(dn, brand.name, 0, "none", ["known-good domain (the charity's own)"], known_good=True)

    # Unicode + skeleton views of each label.
    uni_labs = [puny_decode(l) for l in labs]
    unicode_form = ".".join(uni_labs)
    has_idn = any(l.startswith("xn--") for l in labs)
    ascii_join = dn
    skel_labs = [skeleton(u) for u in uni_labs]
    skel_join = ".".join(skel_labs)

    # Split off the registered label (SLD) from any subdomain, so a fraud word in
    # the name someone registered (redcross-donate.com) weighs more than one in a
    # subdomain of a chapter site (support.redcrossal.org).
    sld_label, suffix, sub = sld_parts(dn)
    sld_skel = skeleton(puny_decode(sld_label))
    sub_skel = skeleton(puny_decode(sub)) if sub else ""
    plausible_npo = suffix.split(".")[-1] in ("org", "us", "ngo", "charity", "int")

    reasons: list[str] = []
    score = 0
    fired = set()

    def add(key: str, reason: str):
        nonlocal score
        if key in fired:
            return
        fired.add(key)
        score += W[key]
        reasons.append(reason)

    # Fraud keyword in the registered label (strong) vs only in a subdomain (weak
    # -- legitimate sites have donate./give./support. subdomains too). A keyword
    # in the TLD (the ".help" of redcross.help) is handled as alt-TLD, not here.
    kw_sld = next((k for k in kws if k in sld_label or k in sld_skel), None)
    kw_sub = next((k for k in kws if k in sub or k in sub_skel), None) if sub else None
    present_kw = kw_sld or kw_sub

    affiliate = False

    for t in brand.tokens():
        in_ascii = t in ascii_join
        exact_label_ascii = any(l == t for l in labs)
        exact_label = exact_label_ascii or any(s == t for s in skel_labs)
        in_skel = t in skel_join
        in_sld = (t in sld_label) or (t in sld_skel)

        # Homoglyph: brand shows up only after de-confusing (and not in raw ASCII).
        if in_skel and not in_ascii:
            add("homoglyph",
                f'contains "{t}" only after undoing look-alike characters '
                f'(decodes to "{unicode_form}") -- a classic impersonation trick')

        # Combosquat: full weight only when the fraud word is in the registered
        # name; a keyword in a subdomain is a weak signal on its own.
        if (in_ascii or in_skel) and kw_sld:
            add("combosquat",
                f'pairs the brand "{t}" with the fraud-pattern word "{kw_sld}" in the registered name')
        elif (in_ascii or in_skel) and kw_sub:
            add("combosquat_weak",
                f'has the fraud word "{kw_sub}" in a subdomain next to the brand "{t}" (weak alone)')

        # Exact brand label (plain ASCII) on a registrable the charity does not own.
        if exact_label_ascii and registrable(dn) not in brand.good_domains:
            add("alt_exact",
                f'uses the exact brand "{t}" on a domain the charity may not own ({registrable(dn)})')

        # Plain substring (brand embedded in a bigger label).
        if in_ascii and not exact_label:
            add("substring", f'embeds the brand "{t}" inside a larger name')

        # Typosquat: small edit distance to the brand on any single label.
        if len(t) >= 4:
            best = min((levenshtein(l, t) for l in labs + skel_labs), default=99)
            if best == 1:
                add("typo1", f'is one character off from "{t}" (likely a typo-squat)')
            elif best == 2 and len(t) >= 6:
                add("typo2", f'is two characters off from "{t}"')

        # Regional-affiliate shape: brand + a place name AS the registered label,
        # on a nonprofit-ish domain, with no fraud word in that label. Almost
        # always a real local chapter -- surface it to confirm, not to alarm.
        if in_sld and not kw_sld and plausible_npo:
            rem = affiliate_remainder(sld_label, t) or affiliate_remainder(sld_skel, t)
            if rem and is_geo(rem):
                affiliate = True

    if present_kw and not reasons:
        add("keyword_only", f'contains the fraud-pattern word "{present_kw}" (no brand match)')

    if has_idn and reasons:
        add("idn_penalty", "uses an internationalised (xn--) domain label")

    # Strict brands (short/generic tokens like "care", "hope", "wish"): a bare
    # substring or typo is not enough -- demand a strong signal to fire.
    if brand.strict:
        strong = {"homoglyph", "combosquat", "alt_exact"} & fired
        if not strong:
            score = min(score, ALERT_THRESHOLD - 1)
            if reasons:
                reasons.append("(brand token is generic -- held below alert level without stronger evidence)")

    # A legitimate-looking affiliate is held below the alert line (unless a hard
    # impersonation signal such as a homoglyph also fired) and reported apart.
    is_affiliate = affiliate and "homoglyph" not in fired
    if is_affiliate:
        score = min(score, ALERT_THRESHOLD - 1)
        reasons.append("looks like a regional affiliate (brand + place name) -- confirm, then "
                       "add to the allowlist so it stops being flagged")

    score = max(0, min(100, score))
    if is_affiliate:
        sev = "affiliate"
    elif score >= HIGH_THRESHOLD:
        sev = "high"
    elif score >= ALERT_THRESHOLD:
        sev = "medium"
    elif score > 0:
        sev = "low"
    else:
        sev = "none"

    return Match(
        domain=dn,
        brand=brand.name,
        score=score,
        severity=sev,
        reasons=reasons,
        unicode_form=unicode_form if unicode_form != dn else "",
        affiliate=is_affiliate,
    )


def best_match(domain: str, brands: list[Brand], keywords: list[str] | None = None) -> Match | None:
    """Score a domain against every brand; return the highest-scoring match."""
    best: Match | None = None
    for b in brands:
        m = score_candidate(domain, b, keywords)
        if m.known_good:
            # a known-good hit on any brand means this is a real charity domain; stop.
            return m
        if best is None or m.score > best.score:
            best = m
    return best
