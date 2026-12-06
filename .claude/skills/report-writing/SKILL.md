---
name: report-writing
description: Write and revise reports so they read as professional documents written by a person, not as chat output. Use when drafting or editing any report (technical assessment, security or threat-model report, incident or postmortem, research or analysis, audit, feasibility study, status or progress report, proposal), when turning notes or analysis into a report, or when the user says a report "sounds like AI", "reads like a chatbot", has curt or slogan-like titles, or is full of fragments. Covers the title and headings, sentence and paragraph construction, document framing, and structure. Applies to reports in any language, including Vietnamese.
---

# Report writing

## The problem this solves

Machine-written reports fail in a recognisable way. The sentences are clipped into labels and phrases ("Root cause: config drift."), headings are compressed into slogans ("Prevention: Defense in Depth", "Results are data"), paragraphs shrink to one line that lands like a punchline, and the whole document is framed as a reply to whoever asked for it. Each of these on its own looks efficient. Together they make the document read as an answer to a prompt rather than as a report that an organisation would sign, circulate and file.

A professional report is written for a reader who did not ask the question, may read it months later, and needs to act on it or defend it. Every rule below follows from that reader.

## Order of work

1. **Fix the frame.** Decide who the report is for, who it is from, and what decision or record it supports. Remove anything addressed to the requester instead of the reader (see "Document framing").
2. **Fix the structure.** Choose the skeleton for the report type from `references/structures.md`. Do not invent a new structure when a conventional one exists; readers navigate by convention.
3. **Write the title and headings** using `references/titles.md`. This is where curtness is most visible, so give it its own pass.
4. **Write or rewrite the prose** using the rules below. Worked before-and-after passages are in `references/examples.md`.
5. **Run the check:** `uv run python .claude/skills/report-writing/scripts/check_report.py <file.md>` from the repository root (stdlib only, no dependencies). It reads the file and prints flagged lines; it changes nothing. Treat its output as a list of places to look, not as a verdict, then do the manual checklist at the end of this file.

## Titles and headings

The full guidance with examples is in `references/titles.md`. The core rules are:

- **The report title is a complete descriptive name** of what was examined, for whom, and in what capacity, for example "Security Assessment of the Text-to-SQL Capability in the Acme Platform". It is not a topic word, a slogan or a question. Part numbers, versions and dates belong in the metadata block under the title, not inside it.
- **Section headings name their content precisely.** Conventional names (Executive Summary, Scope, Methodology, Findings, Recommendations, Appendices) are correct as they are and should not be decorated. Content headings use a full noun phrase ("Defence-in-Depth Controls for Generated Queries") or, for a finding, a declarative statement of the finding ("The Agent Executes Queries Under a Shared Privileged Identity").
- **Do not split a heading into a label and a slogan** with a colon or a dash ("Prevention: Defense in Depth", "L1 — Identity: run every query as the asking user"). Merge the two halves into one phrase that says what the section contains.
- **No colloquial, cute or rhetorical headings** ("Talking the model into it", "What to do when it happens", "Why this matters"). Headings are labels for navigation, not hooks.
- **Keep heading grammar parallel** across siblings. If one finding heading is a statement, all of them are.

## Sentences

- **Every sentence in body text is a full clause** with a subject and a finite verb. "Read-only replica or read-only transactions; no agent superuser." is a note, not a sentence. Write who does what: "Queries should run against a read-only replica, and the agent should not hold a superuser account."
- **Do not open sentences with a bold label and a colon** ("**Scope note:** this is…", "**Guiding principle:** *the model proposes…*", "**Bottom line:**", "**Key takeaway:**"). Fold the label into the sentence: "This analysis is limited to the design; no code, configuration or running system was tested."
- **No slogans or aphorisms** as a substitute for an argument ("the model proposes, deterministic layers decide"; "correctness is security"). If the idea matters, state it as a claim and support it. A memorable phrase may appear once, inside a sentence that explains it.
- **Connect sentences explicitly.** Use the logical relation (because, therefore, however, as a result, in contrast, for this reason) rather than stacking independent statements and leaving the reader to infer the link.
- **Aim for moderate, varied length.** Most sentences in a report fall between roughly 15 and 30 words. Short sentences are fine when they carry a full thought; strings of five-word sentences are not. Very long sentences that hold three ideas should be split at the idea boundaries, not chopped into fragments.
- **Name actors.** Prefer "the vendor should provide" or "the platform team will" over agentless passives and over imperatives aimed at nobody ("Fail closed on sovereignty").
- **Calibrate claims.** State verified facts plainly, state inferences as inferences ("the deck suggests", "we assess that"), and keep one hedge per claim at most.

## Paragraphs

- **A paragraph develops one point:** a topic sentence that states it, sentences that support it with evidence or reasoning, and, where useful, a sentence that draws the implication. Three to six sentences is typical; length should vary with the material.
- **No one-sentence paragraphs used for emphasis** and no closing punchline lines ("The validator is defence in depth. If it is wrong, L5 must still hold." standing alone). Attach the point to the paragraph it concludes, or develop it into a paragraph of its own.
- **Do not end sections by restating them.** A section ends when its last point is made.

## Lists, tables and emphasis

- **Use prose for reasoning** and lists only for items that are genuinely parallel and separable, such as requirements, steps or inventory items. Three consequences of an argument are usually better as a paragraph.
- **When a bullet states a claim or an action, write it as a full sentence.** Bullets that are bare noun phrases or semicolon-chained fragments should become sentences or a table.
- **Introduce every list, table and figure with a sentence** that says what it shows and why it is there, and refer to it by number ("Table 3 lists…").
- **Table cells may be phrases.** Tables are the right home for terse, structured data; the curtness rule applies to body text, not to cells.
- **Bold is for defined terms at first use and for nothing else** in running text. Do not bold the key phrase of every sentence or bullet; if everything is emphasised, nothing is. Italics are for titles of documents, foreign terms and rare genuine emphasis.

## Document framing

A report is a document from an author or organisation to a reader, not a reply in a conversation.

- **Never address the requester** or refer to the request: no "Here is the report", "As you asked", "You mentioned", "Let me know if", "I hope this helps", "Happy to dig deeper".
- **No meta-commentary about the writing**: no "This report will explore", "Let's look at", "It's worth noting", "In this section we will". Begin each section with its substance.
- **Use the voice the document calls for.** Organisational reports use "we" for the authoring team or the third person; formal and academic reports use the third person. Second person ("you") appears only in procedures addressed to an operator.
- **Open with a metadata block**: title, prepared for, prepared by, date, version, status and classification where relevant. Leave a bracketed placeholder for anything not known rather than inventing it.
- **Executive summary first, written last.** It states the purpose, the main findings, the overall assessment and the key recommendations in prose that a reader can act on without reading further. It is not a teaser and not a bullet list of headings.
- **State scope, sources and limitations in sentences** in their own section, not as label-led notes under the title.
- **Recommendations name an owner, an action, a reason and, where possible, a priority or timeframe.**
- **No chat conventions**: no TL;DR, no emoji, no "Key takeaways" boxes, no rhetorical questions, no exclamation marks.

## Do not overcorrect

The goal is professional prose, not inflated prose. Do not replace curt sentences with padded ones ("It is important to note that, in light of the foregoing considerations…"), do not swap plain words for formal ones (use, not utilise), and do not remove precision to gain flow. Technical identifiers, IDs and references (TS02, OWASP LLM01:2026) stay exactly as they are. A well-built short sentence is still welcome; the target is the clipped fragment and the slogan, not brevity itself.

For word-level AI tells (vocabulary such as "delve", "robust", "seamless", hedge stacking, tricolons, "not just X but Y"), also apply the catalogue in the `de-ai-prose` skill if it is available. Where its rhythm advice conflicts with this skill, for example its suggestion to include very short sentences, this skill takes precedence for reports.

## Language notes

These rules apply in any language. In Vietnamese reports, keep headings in sentence case as is conventional, avoid label-led lines such as "**Lưu ý:**" or "**Kết luận:**" in body text, write recommendations as full sentences with a subject ("Nhà cung cấp cần…", "Đội nền tảng nên…"), and keep English technical terms where the field uses them rather than forcing translations.

## Final checklist

- [ ] The title names the subject, the scope and the kind of report, with no slogan, colon split or question.
- [ ] No content heading is split into "Label: slogan" or "Label — phrase", and sibling headings are parallel.
- [ ] The report opens with a metadata block and an executive summary in prose.
- [ ] No sentence in body text lacks a finite verb, and no line opens with a bold label and a colon.
- [ ] There are no one-sentence emphasis paragraphs or closing punchlines.
- [ ] Bullets are used only for parallel items and every claim-bearing bullet is a full sentence.
- [ ] Bold marks only defined terms.
- [ ] Nothing addresses the requester or narrates the document.
- [ ] Every recommendation has an owner, an action and a reason.
- [ ] The checker's flags have each been reviewed and either fixed or consciously kept.
