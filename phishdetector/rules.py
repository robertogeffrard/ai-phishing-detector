"""Deterministic red-flag checks for technical phishing signals.

Each check returns RedFlag objects with the evidence behind them, so every
verdict can be explained. Weights are points on a 0-100 risk scale.
"""

import ipaddress
import re
from dataclasses import dataclass, asdict

from .parser import domain_of_address

# Brands that phishers commonly imitate, with domains they really send from.
BRANDS = {
    "paypal": ["paypal.com"],
    "microsoft": ["microsoft.com", "office.com", "outlook.com", "live.com", "microsoftonline.com"],
    "office365": ["microsoft.com", "office.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazon.co.uk", "amazonses.com"],
    "google": ["google.com", "gmail.com", "accounts.google.com"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com", "facebookmail.com", "meta.com"],
    "instagram": ["instagram.com"],
    "linkedin": ["linkedin.com"],
    "docusign": ["docusign.com", "docusign.net"],
    "dropbox": ["dropbox.com"],
    "chase": ["chase.com"],
    "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com"],
    "dhl": ["dhl.com"],
    "fedex": ["fedex.com"],
    "ups": ["ups.com"],
    "usps": ["usps.com"],
    "irs": ["irs.gov"],
    "coinbase": ["coinbase.com"],
}

DISPLAY = {"paypal": "PayPal", "office365": "Office 365", "linkedin": "LinkedIn", "docusign": "DocuSign",
           "wellsfargo": "Wells Fargo", "bankofamerica": "Bank of America", "dhl": "DHL", "fedex": "FedEx",
           "ups": "UPS", "usps": "USPS", "irs": "the IRS"}


def brand_name(brand):
    return DISPLAY.get(brand, brand.title())


SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy"}
RISKY_EXT = {".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".bat", ".cmd", ".ps1", ".msi", ".hta", ".jar",
             ".iso", ".img", ".lnk", ".html", ".htm", ".svg", ".docm", ".xlsm", ".pptm", ".zip", ".rar", ".7z"}
FREE_MAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com", "proton.me", "protonmail.com", "icloud.com", "gmx.com", "mail.com"}

URGENCY = ["urgent", "immediately", "within 24 hours", "within 48 hours", "account will be suspended",
           "suspended", "final notice", "action required", "verify now", "unusual activity", "locked",
           "expire", "last warning", "act now", "as soon as possible"]
CREDENTIAL = ["password", "verify your account", "confirm your identity", "login details", "sign in to",
              "social security", "ssn", "credit card", "bank details", "one-time code", "security code", "pin"]
MONEY = ["wire transfer", "gift card", "bitcoin", "payment details", "invoice attached", "change of bank", "new bank account"]

_HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"})


@dataclass
class RedFlag:
    id: str
    title: str
    evidence: str
    explanation: str
    weight: int
    source: str = "rules"

    def to_dict(self):
        return asdict(self)


def registered_domain(host):
    """Rough eTLD+1 (e.g. 'login.paypal.com' -> 'paypal.com'); good enough for comparisons."""
    parts = [p for p in (host or "").lower().split(".") if p]
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in {"co", "com", "org", "net", "gov", "ac"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _edit_distance(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _is_legit(host, brand):
    reg = registered_domain(host)
    return any(reg == registered_domain(d) for d in BRANDS[brand])


def lookalike_brand(host):
    """Return the brand a domain seems to imitate, or None if it doesn't (or is the real thing)."""
    if not host:
        return None
    reg = registered_domain(host)
    label = reg.split(".")[0]
    normalized = label.translate(_HOMOGLYPHS).replace("rn", "m").replace("vv", "w")
    full = host.lower().translate(_HOMOGLYPHS)
    for brand in BRANDS:
        if _is_legit(host, brand):
            return None
    for brand in BRANDS:
        if len(brand) < 4:              # avoid noise from short names like 'ups'
            if label == brand:
                return brand
            continue
        if normalized == brand or (brand in normalized and normalized != label) or brand in full.split(reg)[0]:
            return brand
        if brand in label:              # paypal-security.com, amazon-support.net
            return brand
        if len(brand) >= 6 and _edit_distance(normalized, brand) <= 1:   # amazom, micros0ft
            return brand
    return None


def check_auth(email):
    flags = []
    for mech in ("spf", "dkim", "dmarc"):
        result = email.auth_results.get(mech)
        if result in ("fail", "softfail", "permerror"):
            weight = 25 if mech == "dmarc" else 15
            flags.append(RedFlag(
                f"{mech}_fail", f"{mech.upper()} check failed", f"{mech}={result}",
                f"The receiving server could not confirm this email really came from {email.from_domain or 'the claimed sender'}. "
                "Failed authentication is a strong sign of a spoofed sender.", weight))
    return flags


def check_sender(email):
    flags = []
    domain = email.from_domain
    brand = lookalike_brand(domain)
    if brand:
        flags.append(RedFlag(
            "lookalike_sender", "Sender domain imitates a known brand", domain,
            f"The domain '{domain}' looks like {brand_name(brand)} but is not one of its real domains. "
            "Attackers register near-identical names to fool a quick glance.", 35))

    name = (email.from_name or "").lower().replace(" ", "")
    for b in BRANDS:
        if len(b) >= 4 and b in name and domain and not _is_legit(domain, b) and brand != b:
            weight = 30 if domain in FREE_MAIL else 20
            flags.append(RedFlag(
                "display_name_spoof", "Display name doesn't match the sending address",
                f'"{email.from_name}" <{email.from_address}>',
                f"The name says {brand_name(b)}, but the email was sent from '{domain}'. "
                "Anyone can set a display name, so check the actual address.", weight))
            break

    reply_domain = domain_of_address(email.reply_to)
    if reply_domain and domain and registered_domain(reply_domain) != registered_domain(domain):
        flags.append(RedFlag(
            "reply_to_mismatch", "Replies go to a different domain", f"From: {domain} → Reply-To: {reply_domain}",
            "If you hit Reply, your answer goes somewhere other than the sender shown. "
            "This is common in invoice and CEO-fraud scams.", 20))
    return flags


def _is_ip(host):
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def check_links(email):
    flags, seen = [], set()

    def add(flag):
        if (flag.id, flag.evidence) not in seen:
            seen.add((flag.id, flag.evidence))
            flags.append(flag)

    for link in email.links:
        host = link.domain
        if not host:
            continue
        shown = re.search(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b", link.text.lower())
        if shown and "." in shown.group(1):
            shown_host = shown.group(1)
            if registered_domain(shown_host) != registered_domain(host):
                add(RedFlag(
                    "link_mismatch", "Link text hides a different destination",
                    f"shows '{link.text}' but goes to {host}",
                    "The link looks like it goes to one site, but clicking it takes you somewhere else. "
                    "Hover over links before clicking.", 30))
        if _is_ip(host):
            add(RedFlag("ip_link", "Link points to a raw IP address", link.url,
                        "Real companies link to their own domain names, not bare server addresses.", 20))
        if host.startswith("xn--") or ".xn--" in host:
            add(RedFlag("punycode_link", "Link uses an encoded (punycode) domain", host,
                        "Encoded domains can display as look-alike characters, e.g. a Cyrillic 'а' in place of 'a'.", 20))
        if registered_domain(host) in SHORTENERS:
            add(RedFlag("shortened_link", "Link uses a URL shortener", link.url,
                        "Shortened links hide the real destination.", 10))
        brand = lookalike_brand(host)
        if brand:
            add(RedFlag("lookalike_link", "Link goes to a look-alike domain", host,
                        f"'{host}' imitates {brand_name(brand)} but isn't one of its real domains.", 30))
        if link.url.lower().startswith("http://") and any(w in link.text.lower() for w in ("login", "sign in", "verify", "account")):
            add(RedFlag("insecure_login_link", "Login link isn't encrypted (http://)", link.url,
                        "Real login pages always use https.", 10))
    return flags


def check_attachments(email):
    flags = []
    for name in email.attachments:
        lower = name.lower()
        exts = re.findall(r"\.[a-z0-9]{1,5}", lower)
        if len(exts) >= 2 and exts[-1] in RISKY_EXT and exts[-2] in {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt"}:
            flags.append(RedFlag("double_extension", "Attachment disguises its real file type", name,
                                 f"'{name}' pretends to be a {exts[-2]} file but is really {exts[-1]}.", 45))
        elif exts and exts[-1] in RISKY_EXT:
            weight = 25 if exts[-1] not in {".zip", ".rar", ".7z", ".html", ".htm"} else 15
            flags.append(RedFlag("risky_attachment", "Risky attachment type", name,
                                 f"{exts[-1]} files can run code or open fake login pages. Don't open unexpected ones.", weight))
    return flags


def _found(text, phrases):
    return [p for p in phrases if re.search(rf"\b{re.escape(p)}\b", text)]


def check_language(email):
    """Simple keyword cues. The AI layer does the deeper reading of tone and intent."""
    text = f"{email.subject}\n{email.body}".lower()
    flags = []
    hits = _found(text, URGENCY)
    if hits:
        flags.append(RedFlag("urgency", "Pressure or urgency language", ", ".join(f"'{h}'" for h in hits[:4]),
                             "Scammers rush you so you act before thinking it through.", min(10 + 5 * len(hits), 20)))
    hits = _found(text, CREDENTIAL)
    if hits:
        flags.append(RedFlag("credential_request", "Asks for login or personal details", ", ".join(f"'{h}'" for h in hits[:4]),
                             "Legitimate companies don't ask you to confirm passwords or sensitive data by email.", 20))
    hits = _found(text, MONEY)
    if hits:
        flags.append(RedFlag("payment_request", "Asks for money or payment changes", ", ".join(f"'{h}'" for h in hits[:4]),
                             "Requests for gift cards, wires or new bank details should be confirmed by phone with a known number.", 20))
    return flags


ALL_CHECKS = [check_auth, check_sender, check_links, check_attachments, check_language]


def run_rules(email):
    flags = []
    for check in ALL_CHECKS:
        flags.extend(check(email))
    return flags
