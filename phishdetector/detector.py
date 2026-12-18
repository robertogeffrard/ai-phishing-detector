"""Combine rule checks and AI analysis into a verdict with evidence."""

from dataclasses import dataclass, field, asdict
from typing import Optional

from . import ai
from .parser import parse_email
from .rules import RedFlag, run_rules

PHISHING_AT = 70
SUSPICIOUS_AT = 40


@dataclass
class Verdict:
    source_name: str
    subject: str
    sender: str
    verdict: str            # "Likely phishing" | "Suspicious" | "Likely safe"
    score: int              # 0-100
    confidence: str         # "high" | "medium" | "low"
    rule_score: int
    ai_score: Optional[int]
    summary: str
    red_flags: list = field(default_factory=list)
    ai_note: str = ""

    def to_dict(self):
        d = asdict(self)
        d["red_flags"] = [f.to_dict() if hasattr(f, "to_dict") else f for f in self.red_flags]
        return d


def _label(score):
    if score >= PHISHING_AT:
        return "Likely phishing"
    if score >= SUSPICIOUS_AT:
        return "Suspicious"
    return "Likely safe"


def _confidence(score, rule_score, ai_score):
    margin = min(abs(score - PHISHING_AT), abs(score - SUSPICIOUS_AT))
    agree = ai_score is None or _label(rule_score) == _label(ai_score)
    if margin >= 20 and agree:
        return "high"
    if margin >= 8:
        return "medium"
    return "low"


def combine(rule_score, ai_score):
    """Probabilistic OR: either strong signal can raise the score, both together raise it more."""
    r = rule_score / 100
    if ai_score is None:
        return rule_score
    a = ai_score / 100
    return round(100 * (1 - (1 - r) * (1 - a)))


def _rules_summary(flags, label):
    if not flags:
        return "No technical red flags were found. Stay alert anyway: well-crafted scams can pass every automated check."
    top = sorted(flags, key=lambda f: -f.weight)[:3]
    return f"{label} based on {len(flags)} red flag(s), mainly: " + "; ".join(f.title.lower() for f in top) + "."


def analyze(raw, source_name="email", use_ai=True, client=None):
    email = parse_email(raw)
    flags = run_rules(email)
    rule_score = min(100, sum(f.weight for f in flags))

    assessment, ai_note = None, ""
    if use_ai:
        try:
            assessment = ai.assess(email, flags, client=client)
        except Exception as exc:   # no SDK, no credentials, network, refusal
            ai_note = f"AI analysis unavailable ({type(exc).__name__}); verdict uses rule checks only."

    ai_score = assessment.risk_score if assessment else None
    score = combine(rule_score, ai_score)
    label = _label(score)

    all_flags = list(flags)
    if assessment:
        for t in assessment.tactics:
            all_flags.append(RedFlag("ai_" + t.tactic.lower().replace(" ", "_"), t.tactic,
                                     f"\"{t.quote}\"", t.explanation, 0, source="ai"))
        summary = assessment.summary
    else:
        summary = _rules_summary(flags, label)

    sender = f"{email.from_name} <{email.from_address}>".strip() if email.from_address else "(unknown)"
    return Verdict(source_name, email.subject or "(no subject)", sender, label, score,
                   _confidence(score, rule_score, ai_score), rule_score, ai_score,
                   summary, all_flags, ai_note)
