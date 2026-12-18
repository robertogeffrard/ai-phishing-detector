"""Parse raw emails (.eml or pasted text) into a structured ParsedEmail."""

import re
from dataclasses import dataclass, field
from email import policy
from email.parser import Parser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

URL_RE = re.compile(r"""https?://[^\s<>"')\]]+""", re.IGNORECASE)


@dataclass
class Link:
    url: str
    text: str = ""      # visible text; empty for bare URLs in plain text

    @property
    def domain(self):
        return domain_of_url(self.url)


@dataclass
class ParsedEmail:
    subject: str = ""
    from_name: str = ""
    from_address: str = ""
    reply_to: str = ""
    return_path: str = ""
    auth_results: dict = field(default_factory=dict)    # {"spf": "fail", ...}
    body: str = ""                                       # readable text
    links: list = field(default_factory=list)
    attachments: list = field(default_factory=list)      # file names

    @property
    def from_domain(self):
        return domain_of_address(self.from_address)


def domain_of_address(address):
    return address.rsplit("@", 1)[-1].lower().strip(" >") if "@" in (address or "") else ""


def domain_of_url(url):
    try:
        host = urlparse(url if "://" in url else f"http://{url}").hostname or ""
    except ValueError:
        return ""
    return host.lower().rstrip(".")


class _HTMLExtractor(HTMLParser):
    """Collect visible text and <a href> links (with their visible text)."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text, self.links = [], []
        self._href, self._link_text, self._skip = None, [], 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "a":
            self._href = dict(attrs).get("href")
            self._link_text = []
        elif tag in ("br", "p", "div", "tr", "li"):
            self.text.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        elif tag == "a" and self._href is not None:
            self.links.append(Link(self._href.strip(), " ".join("".join(self._link_text).split())))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._href is not None:
            self._link_text.append(data)


def _parse_auth_results(values):
    results = {}
    for value in values:
        for mech in ("spf", "dkim", "dmarc"):
            m = re.search(rf"\b{mech}\s*=\s*(\w+)", value, re.IGNORECASE)
            if m and mech not in results:
                results[mech] = m.group(1).lower()
    return results


def parse_email(raw):
    """Parse raw email text. Text with no headers is treated as a bare body."""
    msg = Parser(policy=policy.default).parsestr(raw)
    if not msg.keys():                 # pasted body only
        msg = None

    parsed = ParsedEmail()
    texts, html_parts = [], []

    if msg is None:
        texts.append(raw)
    else:
        parsed.subject = str(msg.get("Subject", "") or "")
        parsed.from_name, parsed.from_address = parseaddr(str(msg.get("From", "") or ""))
        parsed.reply_to = parseaddr(str(msg.get("Reply-To", "") or ""))[1]
        parsed.return_path = parseaddr(str(msg.get("Return-Path", "") or ""))[1]
        parsed.auth_results = _parse_auth_results(
            [str(v) for v in (msg.get_all("Authentication-Results") or [])]
            + [str(v) for v in (msg.get_all("Received-SPF") or [])]
        )
        for part in msg.walk():
            if part.is_multipart():
                continue
            filename = part.get_filename()
            if filename or part.get_content_disposition() == "attachment":
                parsed.attachments.append(filename or "(unnamed)")
                continue
            try:
                content = part.get_content()
            except (LookupError, ValueError):
                continue
            if not isinstance(content, str):
                continue
            if part.get_content_type() == "text/html":
                html_parts.append(content)
            elif part.get_content_type() == "text/plain":
                texts.append(content)
        if not texts and not html_parts and not msg.is_multipart():
            texts.append(msg.get_payload())

    links = []
    for html in html_parts:
        ex = _HTMLExtractor()
        ex.feed(html)
        links.extend(ex.links)
        if not texts:
            texts.append("".join(ex.text))
    for text in texts:
        known = {l.url for l in links}
        links.extend(Link(u.rstrip(".,;")) for u in URL_RE.findall(text) if u.rstrip(".,;") not in known)

    parsed.body = re.sub(r"\n\s*\n+", "\n\n", "\n".join(texts)).strip()
    parsed.links = links
    return parsed
