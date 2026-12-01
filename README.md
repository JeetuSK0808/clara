# CLARA

[![tests](https://github.com/JeetuSK0808/clara/actions/workflows/tests.yml/badge.svg)](https://github.com/JeetuSK0808/clara/actions/workflows/tests.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Certificate-Log Alerting for Registrant Abuse** — a passive monitor that watches
public Certificate Transparency logs for domains impersonating charities, so
donor-fraud infrastructure can be caught as it is stood up.

Part of [The Quintessential Gate](https://thequintessentialgate.vercel.app).

---

## Why this exists

TQG's national census measured which charities *can* be spoofed — 83% of 303,444
U.S. nonprofits have no enforcing email-authentication policy. That is the
**exposure** side.

CLARA is the **threat** side. Every time someone gets a TLS certificate for a
look-alike charity domain — `redcross-donate.com`, `stjvde.org`, a Cyrillic
`redcrоss.com` — that certificate is written to public, append-only
Certificate Transparency logs within minutes. CLARA reads those logs, compares
every new certificate name against a watchlist of real charities, and flags the
ones that look like impersonation — often before a single phishing email goes out.

Together: the census says *who is exposed*; CLARA says *who is being targeted right now*.

## What it is (and isn't)

- **Passive and public-data only.** CLARA reads Certificate Transparency logs.
  It never connects to, probes, or fetches the suspicious domains themselves.
  Same ethic as the census.
- **Explainable.** Every alert says *why* it fired in plain language. A tool that
  can't explain itself just cries wolf.
- **A flag, not an accusation.** A high score means "a human should look at this,"
  not "this is proven malicious." A hit can be a regional affiliate or the
  charity's own new microsite. CLARA surfaces evidence; people judge.
- **It does not take anything down.** Takedown means reporting to the certificate
  authority, registrar, or host — a human decision, outside what CLARA does. CLARA
  produces the evidence packet that makes that report easy.

## How it works

```
watchlist (real charities)                 Certificate Transparency logs
        |                                            |  (via crt.sh)
        +--------------------+   +-------------------+
                             v   v
                      for each brand token:
                        fetch new certs  ->  score each domain name
                                                 |
                 confusable.py scoring:          v
                 - exact brand on a TLD the charity doesn't own
                 - combosquat: brand + a fraud word (donate/verify/secure...)
                 - typosquat: 1-2 edits from the brand
                 - homoglyph: brand only after undoing look-alike characters
                   (Cyrillic/Greek/leetspeak, IDN xn-- decoding)
                                                 |
                                                 v
                 skip the charity's own domains  ->  remember what's been seen
                                                 ->  report only NEW look-alikes
```

The "remember what's been seen" step (a small SQLite DB) is what makes CLARA a
*monitor* rather than a one-off search: re-running only surfaces newly-issued
look-alikes.

### The scoring, briefly

Each candidate domain is scored 0–100 against a brand. Signals stack:

| signal | points | example |
|---|---|---|
| homoglyph (brand appears only after de-confusing) | 60 | `redcrоss.com` (Cyrillic о) |
| combosquat (brand + fraud keyword) | 50 | `redcross-donate.com` |
| exact brand on an unowned domain | 45 | `redcross.help` |
| typo, 1 edit | 42 | `redcros.org` |
| brand embedded in a larger name | 30 | `secure-redcross-foundation.com` |
| typo, 2 edits | 24 | |

`>= 40` alerts (medium); `>= 60` is high. Generic/short brand tokens (`care`,
`heart`, `water`) are marked **strict** — a bare substring or typo won't fire for
them; they need a strong signal (combosquat / homoglyph / exact-alt-TLD) to alert.
The charity's own known domains never alert.

**Affiliates, not squats.** The hard part of a credible monitor is not catching
squats — it's *not* screaming about legitimate local chapters. `redcrossal.org`
(American Red Cross of Alabama) is a real affiliate, not an impersonator. CLARA
recognizes the "brand + place name, on a nonprofit domain, no fraud word in the
registered name" shape and sorts those into a separate **"affiliates to confirm"**
list instead of the alert pile. A fraud keyword weighs full only in the registered
name (`redcross-donate.com`), not in a subdomain (`donate.redcrossga.org`) that
legitimate chapters also use. Confirm an affiliate once and `clara allow` adds it to
the allowlist so it never shows again.

## Install

No dependencies beyond the Python standard library (3.9+). Uses `urllib`,
`sqlite3`, `unicodedata`.

```bash
cd ~/tqg/clara
python3 -m clara --help
```

## Usage

```bash
# scan every watched charity against live CT logs, write a styled HTML report
python3 -m clara scan --html

# scan just a few brands, only strong hits
python3 -m clara scan --brand redcross --brand "st. jude" --min-score 60

# prove the pipeline offline (no network), using the bundled sample
python3 -m clara scan --source fixture --fixture tests/fixtures/crtsh_sample.json --html

# list / manage the watchlist
python3 -m clara brands
python3 -m clara add-brand --name "Example Relief" --token examplerelief --good examplerelief.org
python3 -m clara allow --brand redcross --domain redcrossal.org   # confirm an affiliate
python3 -m clara import-tqg --limit 100      # seed brands from the TQG census DB

# show remembered alerts
python3 -m clara list-alerts --min-severity medium
```

Reports are written to `out/` as JSON (machine-readable), Markdown (readable), and
optionally HTML (styled like the TQG site, forwardable).

## The data source, honestly

CLARA's default source is **crt.sh**, the free public CT-log search. crt.sh is
frequently slow and often returns `502 Bad Gateway` for minutes at a time — this
is normal for the service. CLARA handles it: a real timeout, exponential backoff,
per-brand error isolation (one failed brand never sinks the run), and a clean
empty result when the service is down. The architecture (`sources.py`) is built so
a direct RFC-6962 log tailer or another provider can be added as a second source
without touching the scoring. The bundled fixture lets the entire pipeline be run
and tested with no network at all.

## Tests

```bash
python3 tests/test_confusable.py      # 9 tests, no network, no deps
# or: python3 -m pytest tests/ -q
```

The tests pin the scoring behavior (known-good never alerts, combosquat/typo/
homoglyph/alt-TLD all fire, generic brands are suppressed, unrelated domains stay
silent) and run the full fixture scan end-to-end, including that a second run is
quiet.

## Limitations

- Coverage is only as good as the watchlist. The starter list is ~30 major U.S.
  charities; extend it with `add-brand` or `import-tqg`.
- `crt.sh` is a dependency and an availability risk (see above).
- eTLD+1 handling is a small public-suffix subset, not the full PSL — fine for the
  `.org`/`.com`/`.net` world charities live in, approximate for exotic ccTLDs.
- A flag is a lead, not proof. False positives (regional affiliates, the charity's
  own new sites) are expected and handled by human review, not auto-action.

## Layout

```
clara/
  confusable.py   scoring brain (pure, tested)
  watchlist.py    load/save the protected-charity list
  sources.py      crt.sh source + offline fixture source
  store.py        SQLite "what have we seen" state
  monitor.py      orchestration
  report.py       JSON / Markdown / styled HTML
  cli.py          command line
data/
  watchlist.json  the protected charities (all public facts)
  keywords.json   fraud-pattern words
tests/            unit + end-to-end, offline
```
