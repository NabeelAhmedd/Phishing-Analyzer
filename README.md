# Phishing Email Analyser

A Python command-line tool that parses raw email files (`.eml`) and produces a weighted risk assessment: authentication verification (SPF/DKIM/DMARC), sender-spoofing detection, URL intelligence (suspicious TLDs, shorteners, IP-based links, brand impersonation via character substitution, misleading subdomains), and urgency-language detection — combined into a transparent 0–100 risk score with a full breakdown of every contributing factor.

Built to demonstrate practical phishing-analysis and SOC triage skills: the kind of structured, explainable first-pass check an analyst runs before escalating or dismissing a reported email.

---

## What it checks

| Category | What it looks for | Points |
|---|---|---|
| **SPF** | Sender Policy Framework result from the `Authentication-Results` header | +15 on fail |
| **DKIM** | DomainKeys Identified Mail result | +10 on fail |
| **DMARC** | Domain-based Message Authentication result | +15 on fail |
| **Return-Path mismatch** | Bounce address domain differs from the `From` domain | +15 |
| **Reply-To mismatch** | Reply address domain differs from the `From` domain | +15 |
| **Suspicious URL** | Link uses a known high-abuse top-level domain (`.xyz`, `.top`, `.click`, etc.) | +15 |
| **Shortened URL** | Link uses a known shortening service (`bit.ly`, `tinyurl.com`, etc.), hiding the real destination | +5 |
| **IP-based URL** | Link points to a raw IP address instead of a domain name | +10 |
| **Unencrypted HTTP** | Link uses `http://` instead of `https://` | +3 |
| **Possible brand impersonation** | Domain contains a known brand name after normalising common character substitutions (`0`→`o`, `1`→`l`, `3`→`e`, etc. — catches lookalikes like `paypa1-secure.xyz`) | +20 |
| **Misleading subdomain** | A real brand name appears as a *subdomain* of an unrelated domain (e.g. `paypal.com.fake-site.xyz`) | +15 |
| **Urgency language** | Body text contains pressure phrases ("act now", "suspended", "final notice", "verify your account", etc.) | +10 |

Final classification bands:

| Score | Classification |
|---|---|
| 75–100 | Critical Risk |
| 50–74 | High Risk |
| 25–49 | Medium Risk |
| 0–24 | Low Risk |

---

## Usage

```bash
# Analyse a single email
python analyser.py sample_emails/phishing/phishing-01.eml

# Analyse every .eml file in a folder
python analyser.py --batch sample_emails/phishing/
```

No external API key or paid service is required — the entire analysis runs offline using the Python standard library, plus `colorama` for colour-coded terminal output.

### Requirements
```bash
pip install colorama
```

---

## Sample Results

15 sample emails were tested across three categories to validate the scoring logic end-to-end. Full output and analysis for every sample is in [`findings.md`](findings.md).

| Category | Samples | Score Range | All Classified As |
|---|---|---|---|
| Legitimate | 5 | 0 – 10 | Low Risk ✔ |
| Borderline | 4 | 0 – 13 | Low Risk ✔ |
| Phishing | 6 | 48 – 100 | Medium to Critical Risk ✔ |

The clear separation between the legitimate/borderline group (never above 13) and the phishing group (never below 48) is the most important validation result: the scoring weights were tuned so that a handful of weak signals (a shortened URL, one urgency phrase) never pushes a clean email into a false-positive "high risk" classification, while real phishing indicators compound quickly and reliably cross into Critical Risk.

---

## Project Structure

```
phishing-analyser/
├── README.md
├── findings.md                  ← detailed write-up of all 15 sample analyses
├── analyser.py                   ← main tool
├── requirements.txt
└── sample_emails/
    ├── legitimate/                (5 samples)
    ├── borderline/                (4 samples)
    └── phishing/                  (6 samples)
```

---

## Design Notes

- **Weighted, not binary:** each indicator contributes a specific point value rather than a flat "flag/no flag", so an email with one weak signal (a urgency phrase) scores very differently from one with five compounding signals (failed auth + spoofed sender + impersonated brand + suspicious link), reflecting how real risk actually accumulates.
- **Homoglyph-aware brand detection:** the brand-impersonation check normalises common character substitutions before comparing against known brand names, so it catches `paypa1-secure.xyz` (digit "1" for letter "l") and similar lookalike domains that a naive substring match would miss.
- **Transparent scoring:** every point added to the final score is logged with a plain-English reason in the `reasons` list. An analyst (or an auditor) can see exactly why an email was scored the way it was — this matters for a triage tool, where trust depends on explainability, not a black-box verdict.
- **Resistant to false positives on urgency alone:** `legitimate_urgent.eml` deliberately tests an email that is legitimate but uses the word "urgent" in its subject (an IT maintenance notice). It correctly scores only 10/100 (Low Risk) — confirming that a single soft signal doesn't overwhelm an otherwise clean email.
- **CLI with single-file and batch modes:** supports both `analyser.py <file>.eml` for one-off triage and `analyser.py --batch <folder>/` for processing an entire inbox export or sample set at once, with a summary count at the end.

## Known Limitation (identified during testing)

`phishing_04.eml` (a bank-impersonation sample) was missing a `From` header entirely, which the tool handled without crashing but returned an empty `From Domain`. This is noted as a finding rather than hidden: a production version of this tool should explicitly flag "missing From header" as its own high-severity indicator, since a completely absent sender identity is itself suspicious and worth a dedicated score contribution rather than just an empty string. This is listed under Possible Extensions below.

## Possible Extensions

- Add an explicit score contribution for a missing/malformed `From` header (see Known Limitation above)
- Pipe flagged URLs into a live reputation API (VirusTotal, urlscan.io) instead of static heuristics
- Add attachment hash lookups against VirusTotal
- Layer an LLM-generated plain-English summary on top of the rule-based findings for ticket write-ups, kept as a separate, optional step so the auditable rule-based score always stands on its own

## Skills Demonstrated

Phishing analysis, email header forensics (SPF/DKIM/DMARC), URL threat intelligence, brand-impersonation and homoglyph detection, Python scripting, CLI tool design, SOC triage methodology, risk scoring and classification design.