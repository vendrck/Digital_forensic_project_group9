#!/usr/bin/env python3
"""Flag report-writing tells in a Markdown report.

Read-only: it reads the given file and prints findings. It is a heuristic
pointer to places worth reviewing, not a verdict.

Usage: python3 check_report.py REPORT.md [--max N]
"""
import re
import sys

CONVENTIONAL = {
    "executive summary", "summary", "introduction", "background", "scope",
    "scope and limitations", "methodology", "method", "findings", "results",
    "analysis", "discussion", "recommendations", "conclusion", "conclusions",
    "references", "appendix", "appendices", "contents", "table of contents",
    "glossary", "timeline", "impact", "document history", "open questions",
    "priority recommendations", "threat register", "risk register",
    "residual risk", "root cause analysis", "contributing factors",
    "mục lục", "tóm tắt", "giới thiệu", "phạm vi", "phương pháp", "kết luận",
    "khuyến nghị", "phụ lục", "tài liệu tham khảo",
}

CHAT_PHRASES = [
    r"\bhere(?:'s| is) (?:the|a|an|your)\b", r"\bas you (?:asked|requested|mentioned)\b",
    r"\blet me know\b", r"\bi hope this helps\b", r"\bhappy to\b", r"\blet's\b",
    r"\bin this (?:section|report),? we will\b", r"\bthis report will (?:explore|dive|look)\b",
    r"\bit(?:'s| is) worth noting\b", r"\bdeep dive\b", r"\btl;?dr\b",
    r"\bkey takeaways?\b", r"\bbottom line\b", r"\bin a nutshell\b",
    r"\bwhat you need to know\b",
]
CHAT_RE = re.compile("|".join(CHAT_PHRASES), re.IGNORECASE)

HEADING_RE = re.compile(r"^(#{1,6})\s+(.*)$")
LABEL_LEAD_RE = re.compile(
    r"^\s*(?:>\s*)*(?:\d+\.\s+|[-*+]\s+)?\*\*[^*\n]{1,60}?(?::\*\*|\*\*:|\.\*\*)\s*\S"
)
BOLD_RE = re.compile(r"\*\*[^*\n]+\*\*")
LIST_RE = re.compile(r"^\s*(?:[-*+]|\d+\.)\s+")
SENT_SPLIT_RE = re.compile(r"(?<=[.!?])\s+(?=[A-ZÀ-Ỹ\"'(*])")


def strip_heading_number(text):
    text = re.sub(r"^\d+(?:\.\d+)*\.?\s+", "", text)
    text = re.sub(r"\s*\([^)]*\)\s*$", "", text)  # trailing IDs like (A1, A2)
    return text.strip()


def check_heading(level, raw):
    text = strip_heading_number(raw)
    issues = []
    if re.search(r"\s[—–-]\s|:", text):
        issues.append("heading split into label and phrase (colon or dash)")
    if text.endswith("?"):
        issues.append("question heading")
    if re.match(r"(?i)^(what|why|how|when)\b", text):
        issues.append("rhetorical what/why/how heading")
    words = text.split()
    if level > 1 and len(words) <= 2 and text.lower() not in CONVENTIONAL:
        issues.append("very short content heading; check it names the content")
    if level == 1 and len(words) <= 4:
        issues.append("short report title; name subject, context and document type")
    return issues


def paragraphs(lines):
    """Yield (start_line, [lines]) for plain prose paragraphs."""
    block, start = [], None
    for i, line in enumerate(lines, 1):
        if line.strip() == "":
            if block:
                yield start, block
            block, start = [], None
            continue
        if start is None:
            start = i
        block.append(line)
    if block:
        yield start, block


def is_prose_block(block):
    first = block[0].lstrip()
    if not first:
        return False
    if first[0] in "#|!<`" or first.startswith(">") or LIST_RE.match(first):
        return False
    if first.startswith("---") or first.startswith("<!--"):
        return False
    return True


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return 2
    path = args[0]
    limit = int(args[args.index("--max") + 1]) if "--max" in args else 0

    with open(path, encoding="utf-8") as fh:
        raw_lines = fh.read().splitlines()

    # Blank out fenced code blocks so they are ignored but line numbers survive.
    lines, in_code = [], False
    for line in raw_lines:
        if line.lstrip().startswith("```"):
            in_code = not in_code
            lines.append("")
            continue
        lines.append("" if in_code else line)

    findings = []

    def add(n, kind, text):
        findings.append((n, kind, text.strip()[:110]))

    body_words, bold_count = 0, 0
    for n, line in enumerate(lines, 1):
        m = HEADING_RE.match(line)
        if m:
            for issue in check_heading(len(m.group(1)), m.group(2)):
                add(n, "HEADING", f"{issue}: {m.group(2)}")
            continue
        if line.lstrip().startswith("|"):
            continue  # table cells may be terse
        if LABEL_LEAD_RE.match(line):
            add(n, "LABEL-LEAD", line)
        if CHAT_RE.search(line):
            add(n, "CHAT", line)
        if LIST_RE.match(line) and line.count(";") >= 2:
            add(n, "FRAGMENT-CHAIN", line)
        body_words += len(line.split())
        bold_count += len(BOLD_RE.findall(line))

    for start, block in paragraphs(lines):
        if not is_prose_block(block):
            continue
        text = " ".join(l.strip() for l in block)
        sentences = [s for s in SENT_SPLIT_RE.split(text) if s.strip()]
        if len(sentences) == 1 and len(text.split()) < 30:
            add(start, "ONE-LINER", text)
        elif len(sentences) == 2 and len(text.split()) < 22:
            add(start, "PUNCHLINE?", text)

    findings.sort()
    shown = findings[:limit] if limit else findings
    for n, kind, text in shown:
        print(f"{path}:{n}: [{kind}] {text}")

    counts = {}
    for _, kind, _ in findings:
        counts[kind] = counts.get(kind, 0) + 1
    density = (bold_count / body_words * 100) if body_words else 0
    print("\nSummary:", ", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "no flags")
    print(f"Bold spans per 100 body words: {density:.1f} (above ~1.0 suggests emphasis overuse)")
    if limit and len(findings) > limit:
        print(f"({len(findings) - limit} more not shown; drop --max to see all)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
