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
```
*Full setup and usage instructions are coming with the source code upload.*

## Example
**Input:** an email from `support@paypa1-security.com` with the subject "URGENT: Your account will be suspended in 24 hours"

**Output (abridged):**
> **Verdict: Likely phishing (high confidence)**
> - The sender domain `paypa1-security.com` imitates PayPal (a "1" replaces the "l")
> - The message uses urgency and threat tactics ("suspended in 24 hours")
> - The link text says paypal.com, but the link goes to an unrelated domain
> - It asks you to "verify your password", which legitimate services never do by email

## Roadmap
- [ ] Email parser and rule-based red-flag checks
- [ ] AI tone and intent analysis
- [ ] Scoring and verdict engine
- [ ] REST API and batch mode
- [ ] Browser or mail-client extension

## Skills demonstrated
Email security · social-engineering analysis · SPF/DKIM/DMARC · threat detection · applied LLMs · Python

## Disclaimer
This tool is for education and defensive use. It does not guarantee detection, so report suspicious emails to your security team.
