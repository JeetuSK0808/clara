"""
Unit tests for CLARA's scoring brain and end-to-end fixture scan.
Run: python -m pytest tests/ -q   (or: python tests/test_confusable.py)
No network. No external deps.
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from clara.confusable import (  # noqa: E402
    Brand, levenshtein, puny_decode, registrable, score_candidate, skeleton,
)
from clara.sources import FixtureSource  # noqa: E402
from clara.monitor import run_scan  # noqa: E402
from clara.store import Store  # noqa: E402

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "crtsh_sample.json")

REDCROSS = Brand(name="American Red Cross", token="redcross",
                 good_domains={"redcross.org", "redcrossblood.org"})
CARE = Brand(name="CARE", token="care", good_domains={"care.org"}, strict=True)


def _reasons(m):
    return " ".join(m.reasons).lower()


def test_helpers():
    assert levenshtein("redcross", "redcros") == 1
    assert levenshtein("abc", "abc") == 0
    assert registrable("a.b.redcross.org") == "redcross.org"
    assert registrable("mail.redcross.co.uk") == "redcross.co.uk"
    assert puny_decode("xn--mnchen-3ya") == "münchen"   # münchen
    assert "redcross" in skeleton("redcr0ss")               # leetspeak
    assert "redcross" in skeleton("redcrоss")          # Cyrillic o


def test_known_good_never_alerts():
    for d in ("redcross.org", "www.redcross.org", "donate.redcross.org"):
        m = score_candidate(d, REDCROSS)
        assert m.known_good and m.score == 0, d


def test_combosquat_is_high():
    m = score_candidate("redcross-donate.com", REDCROSS)
    assert m.severity == "high" and m.score >= 60
    assert "combosquat" in _reasons(m) or "fraud-pattern" in _reasons(m)


def test_typosquat_alerts():
    m = score_candidate("redcros.org", REDCROSS)
    assert m.severity in ("medium", "high")
    assert "one character off" in _reasons(m)


def test_homoglyph_alerts():
    m = score_candidate("redcrоss.com", REDCROSS)   # Cyrillic o
    assert m.severity == "high" and m.score >= 60
    assert "look-alike characters" in _reasons(m)


def test_alt_tld_exact_alerts():
    m = score_candidate("redcross.help", REDCROSS)
    assert m.score >= 40
    assert "may not own" in _reasons(m)


def test_unrelated_is_silent():
    m = score_candidate("example.com", REDCROSS)
    assert m.score == 0 and m.severity == "none"


def test_strict_suppresses_generic_substring():
    # "care" inside "healthcare" must NOT alert for the generic brand CARE.
    m = score_candidate("healthcare.com", CARE)
    assert m.score < 40
    # ...but a real combosquat on the same strict brand still fires.
    m2 = score_candidate("care-donate.com", CARE)
    assert m2.severity == "high"


def test_regional_affiliate_is_not_a_squat():
    # brand + state on a .org, fraud word only in a subdomain -> likely chapter
    m = score_candidate("support.redcrossal.org", REDCROSS)
    assert m.affiliate and m.severity == "affiliate" and m.score < 40
    m2 = score_candidate("redcrossgeorgia.org", REDCROSS)
    assert m2.affiliate and m2.severity == "affiliate"
    # but a fraud word in the REGISTERED name beats the affiliate excuse
    m3 = score_candidate("redcrossal-donate.org", REDCROSS)
    assert not m3.affiliate and m3.severity == "high"
    # and a real .com combosquat is unaffected
    m4 = score_candidate("redcross-donate.com", REDCROSS)
    assert not m4.affiliate and m4.severity == "high"


def test_end_to_end_fixture_scan():
    src = FixtureSource(FIX)
    with tempfile.TemporaryDirectory() as d:
        store = Store(os.path.join(d, "t.db"))
        result = run_scan(src, [REDCROSS, CARE], None, store, log=lambda *_: None)
        domains = {a["domain"] for a in result["alerts"]}
        affil = {a["domain"] for a in result["affiliates"]}
        # these must be flagged as squats
        assert "redcross-donate.com" in domains
        assert "redcros.org" in domains
        assert "redcross.help" in domains
        assert "redcrоss.com" in domains
        assert "care-donate.com" in domains
        # these must NOT be squats
        assert "redcross.org" not in domains
        assert "example.com" not in domains
        assert "healthcare.com" not in domains
        # the chapter is an affiliate, not a squat
        assert "support.redcrossal.org" in affil
        assert "support.redcrossal.org" not in domains
        assert "redcrossgeorgia.org" in affil
        # re-run is quiet (monitor remembers what it saw)
        again = run_scan(src, [REDCROSS, CARE], None, store, log=lambda *_: None)
        assert again["alerts"] == [] and again["affiliates"] == []
        store.close()


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in fns:
        try:
            fn()
            print(f"  ok   {fn.__name__}")
        except AssertionError as e:
            failed += 1
            print(f"  FAIL {fn.__name__}: {e}")
        except Exception as e:  # noqa: BLE001
            failed += 1
            print(f"  ERR  {fn.__name__}: {type(e).__name__}: {e}")
    print(f"\n{len(fns) - failed}/{len(fns)} passed")
    raise SystemExit(1 if failed else 0)
