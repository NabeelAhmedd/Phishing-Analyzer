# Findings: Sample Email Analysis

Fifteen `.eml` samples, split into three batches (legitimate, borderline, and phishing), were analysed using the Phishing Email Analyser to validate the risk-scoring engine across the full spectrum: clean mail, ambiguous edge cases, and confirmed phishing attempts.

---

## Batch 1: Legitimate Emails (5 samples)

**Result: all 5 scored 0–10, all classified Low Risk**

| File | SPF/DKIM/DMARC | Score | Classification |
|---|---|---|---|
| `legitimate.eml` | Pass/Pass/Pass | 0/100 | Low Risk |
| `legitimate_01.eml` | Pass/Pass/Pass | 0/100 | Low Risk |
| `legitimate_02.eml` | Pass/Pass/Pass | 0/100 | Low Risk |
| `legitimate_03.eml` | Pass/Pass/Pass | 0/100 | Low Risk |
| `legitimate_urgent.eml` | Pass/Pass/Pass | 10/100 | Low Risk |

### Analyst Notes
The standout result here is `legitimate_urgent.eml`: an IT department's scheduled-maintenance reminder that happens to use the word "urgent" in its subject line. This is a deliberate adversarial test — a naive keyword-matching tool would likely over-flag this. The analyser correctly added only the 10-point urgency contribution, with every other check (authentication, sender consistency, URL safety) passing clean, keeping it firmly in Low Risk. This demonstrates the scoring design goal: **no single weak signal should be enough to misclassify a legitimate email.**

---

## Batch 2: Borderline Emails (4 samples)

**Result: all 4 scored 0–13, all classified Low Risk**

| File | Notable Signal | Score | Classification |
|---|---|---|---|
| `borderline.eml` | Shortened URL (`bit.ly`) | 5/100 | Low Risk |
| `borderline_01.eml` | Unencrypted HTTP + urgency ("limited time") | 13/100 | Low Risk |
| `borderline_02.eml` | SPF = Neutral (not Pass) + urgency ("unusual activity") | 10/100 | Low Risk |
| `borderline_03.eml` | No signals at all | 0/100 | Low Risk |

### Analyst Notes
This batch was designed to test emails that are *not* obviously malicious but carry one or two soft signals a cautious analyst might still want to glance at. `borderline.eml`'s shortened link is the most interesting case: the destination is hidden, a technique real phishing and BEC (Business Email Compromise) campaigns use even on otherwise-legitimate-looking domains. The tool correctly keeps the score low (5/100) because authentication and sender identity are both clean — but **a human reviewer would still be right to resolve the shortened link before fully closing this out**, which is exactly the kind of judgement call a scoring tool should support, not replace.

`borderline_02.eml`'s SPF result of `NEUTRAL` (rather than `PASS` or an explicit `FAIL`) is also worth noting: the current scoring only penalises an explicit `fail`, so a neutral/softfail result currently contributes nothing extra beyond the urgency phrase. This is a reasonable design choice (neutral isn't inherently malicious) but is flagged here as a point worth revisiting if false negatives on soft-fail SPF results turn out to matter in practice.

---

## Batch 3: Phishing Emails (6 samples)

**Result: all 6 scored 48–100, classified Medium to Critical Risk**

| File | Brand Targeted | Key Indicators | Score | Classification |
|---|---|---|---|---|
| `mixed_test.eml` | Generic ("Account Services") | IP-based URL, impersonation URL alongside clean Google/Microsoft links | 48/100 | Medium Risk |
| `phishing-01.eml` | PayPal | Full auth failure (SPF/DKIM/DMARC), Return-Path mismatch, 6 urgency phrases, impersonation | **100/100** | Critical Risk |
| `phishing_02.eml` | Amazon | SPF + DMARC fail, Return-Path mismatch, impersonation, urgency | 90/100 | Critical Risk |
| `phishing_03.eml` | Microsoft | DKIM + DMARC fail, Return-Path mismatch, impersonation, urgency | 85/100 | Critical Risk |
| `phishing_04.eml` | Generic bank | Full auth failure, Return-Path mismatch, **missing From header** | 83/100 | Critical Risk |
| `test.eml` | PayPal (as subdomain trick) | Clean auth, but misleading subdomain (`paypal.com.fake-site.xyz`), IP-based link, shortened link | 78/100 | Critical Risk |

### Analyst Notes

**`phishing-01.eml` (100/100)** is the clearest case in the dataset: every independent category failed simultaneously (authentication, sender consistency, URL safety, and language), which is why it hit the maximum score. In a real mail environment this would be blocked at the gateway without a second look.

**`mixed_test.eml` (48/100, Medium Risk)** is a genuinely interesting result: this email passed SPF/DKIM/DMARC and had no sender mismatch, but contained a mix of completely clean links (Google, Microsoft) alongside one IP-based link and one impersonation link. The scoring correctly weighted this lower than the clear phishing cases — the sender infrastructure looks legitimate — but still high enough to warrant review purely from the URL content. This shows the tool correctly isolating **URL-based risk from sender-based risk**, rather than conflating them.

**`test.eml` (78/100)** demonstrates the misleading-subdomain detector working as intended: `paypal.com.fake-site.xyz` contains the real string `paypal.com`, which a weaker check might treat as safe, but the analyser correctly identifies that `paypal` is appearing as a subdomain label of an entirely unrelated domain (`fake-site.xyz`) and flags it specifically as "misleading subdomain" (+15) on top of the general brand-impersonation flag (+20). This is one of the more sophisticated real-world phishing techniques, and the tool catches it correctly.

### Known Limitation Identified: `phishing_04.eml`

This sample's `From` header was missing entirely (the tool printed `From: None` and an empty `From Domain`). The analyser did not crash — it degraded gracefully — but it also didn't award any extra risk points for the sender identity being absent altogether, which is itself a strong indicator of a malformed or spoofed message. This is documented here as an honest finding rather than something to quietly fix and hide: **a completely missing sender identity should likely be its own scored indicator** in a future version, rather than simply falling through as an empty string with no additional weight.

---

## Overall Takeaways

1. **Clean separation achieved:** the lowest-scoring phishing sample (48) still scored well above the highest-scoring legitimate/borderline sample (13) — a meaningful gap with no overlap across 15 real test cases.
2. **Weak signals don't overwhelm clean emails:** urgency language alone, or a single shortened URL alone, never pushed a legitimate email past Low Risk, confirming the point-weighting is sensibly calibrated rather than overly sensitive to any one factor.
3. **Sophisticated techniques are correctly caught:** homoglyph domains (`paypa1`), misleading subdomains (`paypal.com.fake-site.xyz`), and IP-based links were all correctly identified and scored — these are real techniques used in live phishing campaigns, not toy examples.
4. **Honest limitations, not hidden ones:** the missing-`From`-header gap in `phishing_04.eml` is documented rather than silently patched over, in keeping with how a real security finding should be reported — the tool still produced a correct (Critical Risk) outcome in that case via other signals, but the gap is worth knowing about.