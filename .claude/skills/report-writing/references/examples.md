# Before and after

These passages are taken from a real security assessment (names changed) and rewritten to the standard in `SKILL.md`. The facts are unchanged; only the construction differs.

## Label-led notes under the title

**Before**

> **Scope:** the Text-to-SQL and Text-to-Chart capability of the Dashboard Agent (P16) and every component it touches: edge, Agent Harness, schema retrieval, AI gateway, query engines, business databases, Report Builder, observability.
>
> > **Scope note:** this is a design-level analysis. No code, configuration or running system was tested. Controls described in the deck are treated as *claimed*, not *verified*.

**After** (moved into a Scope and Limitations section)

> This assessment covers the Text-to-SQL and Text-to-Chart capability of the Dashboard Agent (P16) together with every component that a request passes through, from the edge and the Agent Harness to schema retrieval, the AI gateway, the query engines, the business databases, the Report Builder and the observability stack.
>
> The analysis was carried out at design level. No code, configuration or running system was tested, and the controls described in the vendor's architecture deck are therefore treated as claimed rather than verified.

## Slogan as a guiding principle

**Before**

> **Guiding principle:** *the model proposes, deterministic layers decide.* Each layer below must work even if every layer above it has been fooled. Prompt rules and guardrail filters reduce likelihood; they are never the control of record.

**After**

> The controls in this section are built on the principle that the language model may propose a query but may never be the component that decides whether it runs. That decision belongs to deterministic layers, each of which must remain effective even if every layer above it has been deceived. Prompt rules and guardrail filters still have value because they reduce the likelihood of a harmful query, but they cannot serve as the control of record.

## Fragment bullets in recommendations

**Before**

> 1. **Execute as the user (TS02, TS01).** On-behalf-of identity down to the database / Trino session; no agent superuser. This is the single biggest risk reduction.
> 2. **Make the database the boundary (TS01, TS05, TS06).** Read-only replica or read-only transactions, forced RLS not tied to a query-settable variable, Ranger policies on the impersonated user, per-tenant resource groups.

**After**

> 1. The platform team should propagate the requesting user's identity, through an on-behalf-of token, all the way to the database or Trino session, and should remove the shared agent superuser. This change addresses TS02 and TS01 and is the largest single reduction in risk available.
> 2. The platform team should make the database the enforcing boundary for generated queries. In practice this means running them against a read-only replica or in read-only transactions, enforcing row-level security that a query cannot alter through a session variable, applying Ranger policies to the impersonated user and assigning each tenant its own resource group (TS01, TS05, TS06).

## Punchline paragraph

**Before**

> 6. Return a **reason code** for every rejection (feeds detection in section 8).
>
> The validator is defense in depth. If it is wrong, L5 must still hold.

**After**

> 6. Return a reason code for every rejection, so that rejected queries can feed the detection rules described in Section 8.
>
> The validator is one layer of defence rather than the boundary itself. Because a parser-based validator can still contain gaps, the execution controls in Section 6.5 must hold on their own even when a malicious query passes validation.

## Numbered consequences that are really an argument

**Before**

> Three consequences follow:
>
> 1. **The model is not a security boundary.** Prompt injection cannot be fully prevented (OWASP LLM01:2026). Any rule that exists only in the prompt ("only query tenant A", "never DELETE") is a request, not a control.

**After** (a list is still acceptable here because the three consequences are parallel, but each item is now a developed statement without bold slogans)

> Three consequences follow from this difference.
>
> 1. The model cannot act as a security boundary. Prompt injection cannot be fully prevented (OWASP LLM01:2026), so any rule that exists only in the prompt, such as an instruction to query only tenant A or never to issue a DELETE, functions as a request to the model rather than as an enforced control.
