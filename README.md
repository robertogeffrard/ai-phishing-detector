# AI Phishing Detector

![status](https://img.shields.io/badge/status-in%20development-orange) ![python](https://img.shields.io/badge/python-3.11+-blue) ![focus](https://img.shields.io/badge/focus-email%20security-red)

> Analyzes emails, flags likely phishing attempts, and **explains the red flags** behind each verdict, so users learn to spot phishing themselves.

## The problem
Phishing is still one of the most common ways attackers get into organizations. Spam filters miss targeted messages, and users rarely learn *why* an email was dangerous. This tool detects suspicious emails and explains its reasoning in plain language.

## Features
- **Phishing verdict:** each email is rated *likely phishing*, *suspicious*, or *likely safe*, with a confidence score
- **Red-flag breakdown:** spoofed senders, look-alike domains, mismatched link text versus link destination, urgency and pressure tactics, credential requests, and risky attachments
- **Header analysis** of SPF, DKIM and DMARC results and reply-to mismatches
- **Plain-language explanation** of the verdict, so users learn as they go
- **Batch scanning** of exported mailboxes (`.eml` files)

## How it works
```
Email input (.eml / raw text)
        │
        ▼
 Parser ──► headers, sender, body, links, attachments
        │
        ▼
 Rule-based checks ──► domain look-alikes, link mismatches, auth results, risky file types
        │
        ▼
 AI analysis ──► reads tone and intent (urgency, impersonation, credential bait)
        │
        ▼
 Verdict + score + red-flag explanation
```
**Design principle:** deterministic rules catch the technical signals, and the AI handles the social-engineering cues that rules miss. Every verdict comes with the evidence behind it, never just a label.

## Tech stack
| Layer | Technology |
|---|---|
| Language | Python |
| Email parsing | Python `email` library |
| AI | Large language model (local or API-based) |
| Interface | CLI / REST API |

## Getting started
```bash
git clone https://github.com/robertogeffrard/ai-phishing-detector.git
cd ai-phishing-detector
pip install -r requirements.txt
ant auth login        # or: export ANTHROPIC_API_KEY=...
```
No credentials? Use `--offline` to run the rule checks alone.

## Usage
```bash
# One email
python -m phishdetector examples/paypal_phish.eml

# A whole folder of exported .eml files, as a Markdown report
python -m phishdetector examples/ --format markdown -o report.md

# Pipe an email in; rule checks only
cat message.eml | python -m phishdetector --offline
```
Output formats: `text` (default), `markdown`, `json`. The exit code is `2` when any email is rated likely phishing, so it can gate scripts or CI jobs.

### How the score works
- **Rule checks** add points for each technical red flag: failed SPF/DKIM/DMARC, look-alike or spoofed senders, Reply-To mismatches, links whose text hides a different destination, raw-IP, punycode or shortened links, and risky or disguised attachments (`invoice.pdf.exe`).
- **AI analysis** (Claude, `claude-opus-5-5` by default; override with `PHISHDETECTOR_MODEL`) rates tone and intent from 0 to 100 and quotes the phrases behind each tactic. This catches scams with no technical signals, such as a short "are you at your desk?" CEO-fraud message.
- The two scores are combined so a strong signal from either side raises the risk: 70+ is **likely phishing**, 40-69 **suspicious**, below 40 **likely safe**. Confidence drops when the score sits near a threshold or the rules and AI disagree.
- Email content is untrusted: it is passed to the model as delimited data, and the model is told never to follow instructions inside it (and to treat such text as a red flag). If the AI call fails, the verdict falls back to rule checks and says so.

## Project layout
| File | Role |
|---|---|
| `phishdetector/parser.py` | Parse `.eml`/raw text: headers, auth results, body, links (with visible text), attachments |
| `phishdetector/rules.py` | Deterministic red-flag checks and the brand list |
| `phishdetector/ai.py` | Claude tone and intent analysis with structured output |
| `phishdetector/detector.py` | Combine rules and AI into a verdict, score and confidence |
| `phishdetector/report.py` | Text, Markdown and JSON reports |
| `phishdetector/cli.py` | Command-line interface and batch scanning |

## Tests
```bash
pip install -r requirements-dev.txt
pytest
```

## Example
**Input:** an email from `support@paypa1-security.com` with the subject "URGENT: Your account will be suspended in 24 hours"

**Output (abridged):**
> **Verdict: Likely phishing (high confidence)**
> - The sender domain `paypa1-security.com` imitates PayPal (a "1" replaces the "l")
> - The message uses urgency and threat tactics ("suspended in 24 hours")
> - The link text says paypal.com, but the link goes to an unrelated domain
> - It asks you to "verify your password", which legitimate services never do by email

## Roadmap
- [x] Email parser and rule-based red-flag checks
- [x] AI tone and intent analysis
- [x] Scoring and verdict engine
- [x] Batch mode
- [ ] REST API
- [ ] Browser or mail-client extension

## Skills demonstrated
Email security · social-engineering analysis · SPF/DKIM/DMARC · threat detection · applied LLMs · Python

## Disclaimer
This tool is for education and defensive use. It does not guarantee detection, so report suspicious emails to your security team.
