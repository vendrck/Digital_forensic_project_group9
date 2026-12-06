# Titles and headings

Curtness shows most in titles and headings, because a heading is short by nature and the temptation is to compress it further into a label and a slogan. A professional heading is short because it is precise, not because it is clipped.

## The report title

A report title answers three questions: what was examined, in what context, and what kind of document this is. It reads as the name the document would have in a register or a library catalogue.

| Machine-style title | Professional title |
|---|---|
| Text-to-SQL Security in the System | Security Assessment of the Text-to-SQL Capability in the Acme Platform |
| Threat Model of the System — Part 1: Scope and Decomposition | Threat Model of the Acme Platform (metadata: Part 1 of 3, Scope and System Decomposition) |
| Data Lakehouse: Options & Recommendations | Evaluation of Data Lakehouse Architectures for the Acme Platform |
| Incident Postmortem: The Outage | Post-Incident Review of the 14 November 2026 Order Service Outage |
| Q3 Update | Quarterly Progress Report on the Acme Platform Programme, Q3 2026 |
| AI Threats: What You Need to Know | Briefing on Threats Arising from Generative AI Use in the Enterprise |

Rules for the title:

- Use a recognised document type as the head noun: assessment, review, evaluation, analysis, study, report, briefing, proposal, specification, audit.
- Name the real subject. "The System" is a placeholder; use the system's name.
- Put part numbers, version, date and audience in the metadata block, not in the title line. A subtitle is acceptable on a title page as a separate line when it narrows the scope, but it must also be a descriptive phrase, never a slogan.
- No questions, no "what you need to know", no "deep dive", no "everything about", no ampersands in place of "and".

## Section headings

There are two legitimate kinds of section heading, and a report should use them consistently.

**Conventional headings** name a standard part of a report: Executive Summary, Introduction, Scope and Limitations, Methodology, Background, Findings, Analysis, Discussion, Recommendations, Conclusion, References, Appendices. These are correct as single words or short phrases. Do not decorate them ("Findings: What Went Wrong", "Recommendations — Next Steps").

**Content headings** name what a specific section contains. They use either a descriptive noun phrase or, in a findings section, a declarative statement of the finding.

| Machine-style heading | Descriptive noun phrase | Declarative finding |
|---|---|---|
| Prevention: Defense in Depth | Layered Controls for Preventing Text-to-SQL Abuse | — |
| L1 — Identity: run every query as the asking user | Identity Layer: Per-User Query Execution *(only if the layer names are a defined scheme; otherwise:)* Per-User Identity for Query Execution | Queries Should Execute Under the Requesting User's Identity |
| Why Text-to-SQL is a Special Risk | Distinctive Risks of Model-Generated Queries | — |
| Talking the model into it | Direct Prompt Injection | — |
| SQL that looks read-only but is not | Read-Only Bypass Through Side-Effecting SQL | Read-Only Validation Can Be Bypassed by Side-Effecting Statements |
| Reaching data you should not see | Unauthorised Data Access Through Generated Queries | — |
| Incident response: what to do when it happens | Incident Response Procedures for Text-to-SQL | — |
| Results are data | Treatment of Query Results as Untrusted Data | Query Results Are Passed to the Model Without Isolation |

Notes on the table:

- A colon is acceptable in a heading only when the part before it is a defined, numbered scheme the reader already knows (control layers L1 to L9, PASTA stages, phases of a plan) and the part after it is a descriptive phrase, not an instruction or a slogan. Even then, prefer putting the scheme reference in the body or in a parenthesis: "Per-User Identity for Query Execution (Layer L1)".
- Instruction-style headings ("run every query as the asking user") belong in the recommendations, written as full sentences, not in headings.
- Threat and actor IDs in parentheses at the end of a heading are fine: "Direct Prompt Injection (A1, A2)".

## Parallelism and case

- Siblings under the same parent use the same grammatical form: all noun phrases, or all declarative statements.
- Pick one case convention for the document and keep it. English reports commonly use title case for headings; sentence case is also acceptable if consistent. Vietnamese headings use sentence case.
- Numbering (1, 1.1, 1.1.1) is expected in formal reports. Do not go deeper than three levels; if a fourth is needed, the section should be restructured.

## Figure and table captions

Captions are titles too. Write "Figure 2. Layered controls between the model and the business databases", not "Figure 2. Defense in depth". A caption describes what is shown, and the body text says what it means.
