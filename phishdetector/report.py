"""Render verdicts as terminal text, Markdown, or JSON."""

import json

ICON = {"Likely phishing": "🚨", "Suspicious": "⚠️", "Likely safe": "✅"}


def _flags_sorted(v):
    return sorted(v.red_flags, key=lambda f: (f.source != "rules", -f.weight))


def to_text(verdicts):
    out = []
    for v in verdicts:
        out += ["=" * 70,
                f"{ICON.get(v.verdict, '')} {v.verdict.upper()}  (score {v.score}/100, {v.confidence} confidence)",
                f"File:    {v.source_name}",
                f"From:    {v.sender}",
                f"Subject: {v.subject}",
                "",
                v.summary,
                ""]
        if v.red_flags:
            out.append("Red flags:")
            for f in _flags_sorted(v):
                tag = "AI" if f.source == "ai" else "rule"
                out += [f"  • [{tag}] {f.title}: {f.evidence}", f"      {f.explanation}"]
        if v.ai_note:
            out += ["", f"Note: {v.ai_note}"]
        out.append("")
    if len(verdicts) > 1:
        counts = {}
        for v in verdicts:
            counts[v.verdict] = counts.get(v.verdict, 0) + 1
        out.append("Summary: " + ", ".join(f"{n} {k.lower()}" for k, n in counts.items()))
    return "\n".join(out)


def to_markdown(verdicts):
    out = ["# Phishing scan report", ""]
    for v in verdicts:
        out += [f"## {ICON.get(v.verdict, '')} {v.verdict}: {v.subject}",
                f"**Score:** {v.score}/100 ({v.confidence} confidence) · **From:** `{v.sender}` · **File:** `{v.source_name}`",
                "", v.summary, ""]
        if v.red_flags:
            out += ["| Red flag | Evidence | Why it matters |", "|---|---|---|"]
            for f in _flags_sorted(v):
                cell = lambda s: str(s).replace("|", "\\|").replace("\n", " ")
                tag = " *(AI)*" if f.source == "ai" else ""
                out.append(f"| {cell(f.title)}{tag} | {cell(f.evidence)} | {cell(f.explanation)} |")
            out.append("")
        if v.ai_note:
            out += [f"> {v.ai_note}", ""]
    return "\n".join(out)


def to_json(verdicts):
    return json.dumps([v.to_dict() for v in verdicts], indent=2, ensure_ascii=False)


RENDERERS = {"text": to_text, "markdown": to_markdown, "json": to_json}
