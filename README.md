# Buzzmail

> Open-source SaaS architecture for phishing detection on Microsoft 365 (Google Workspace later), focused on the modern attack patterns that bypass reputation-based gateways: ATO, social engineering, boleto fraud, conditional payloads, and empty-body invoice scams.

Status: **early ideation**. No code yet. This document captures architecture and product decisions.

---

## Problem

Reputation- and signature-based email gateways increasingly miss the attacks that matter:

- **Account Take Over (ATO)** sending mail from valid, well-reputed mailboxes that pass SPF/DKIM/DMARC.
- **Social engineering** with no payload at all — empty body, attached PDF/invoice/boleto, the entire attack lives in the request to wire money or pay a fake invoice.
- **Conditional payloads** — links and QR codes that fingerprint the visitor and only deliver the payload when the target matches.
- **Brazil-specific fraud** — fake boletos with valid layouts, manipulated CNPJs, PIX-key swaps. Often pure social engineering with no malicious link or attachment payload at all.

Existing solutions either miss this category, are priced for US enterprises, or lack Brazilian context (boleto, PIX, PT-BR semantics, BR banking norms).

## Design wedges

1. **Brazil-native.** Boleto detection (linha digitável + CNPJ checksum), PIX-key recognition, PT-BR LLM prompts, BR-region sandbox geo, LGPD-first privacy posture.
2. **Privacy-first architecture.** "Infra breach ≠ readable client data leak" via tokenization + isolated vault.
3. **Customer-authored detection rules.** Adopt Sublime Security's MQL syntax so the open-source community rule library transfers in on day one and SOC teams can encode their own context without LLM dependency.
4. **Self-serve onboarding via M365 admin consent.** No MSSP required.

## Solution overview

Post-delivery clawback architecture connected to M365 via Microsoft Graph. New messages trigger Graph change notifications, which feed a tiered detection pipeline. Phish verdicts move the message to a Buzzmail-managed quarantine folder in the customer's mailbox. Reports are delivered to a Buzzmail dashboard, optionally streamed to the customer's SIEM, Slack, or Teams.

Customer's mail itself stays in Exchange Online — Buzzmail is a processor, not a primary store. Buzzmail does keep a tokenized, encrypted secondary copy of bodies for SOC/MSS analyst investigation, with strong protections (see Data Protection Model).

---

## Architecture

### High level

```
                              CUSTOMER (M365 tenant)
                              ───────────────────────
                              Exchange Online (raw mail stays here)
                                         ▲
                                         │ (1) Graph change notification
                                         │ (4) Clawback / move to quarantine
                                         ▼
─────────────────── BUZZMAIL — AWS sa-east-1 (BR data residency) ────────────────────────
                                                                     ┌───────────────────┐
   API Gateway ──► Webhook  ──► SQS (ingest)  ──► Fetch Worker ──►   │ Detection Pipeline │
   (HTTPS, HMAC)   Lambda                          Fargate Spot      │ (in-memory only)   │
                                                   pulls full msg    │                    │
                                                   + attachments     │ Stage 0: Cache     │
                                                   into RAM only     │ Stage 1: MQL Rules │
                                                                     │ Stage 2: Graph +   │
                                                                     │   classifier       │
                                                                     │ Stage 3: LLM       │
                                                                     │ Stage 4: Sandbox   │
                                                                     │   (async)          │
                                                                     └─────────┬──────────┘
                                                                               │ verdict event
                                                                               ▼
   ┌────────────────────────────────────────────────────────────────────────────────────┐
   │  Verdict Bus  (EventBridge)                                                        │
   │     ├─► Postgres (RDS): metadata, claims, hashes — tenant DEK encrypted            │
   │     ├─► Redis: short-TTL dedupe / known-good cache                                 │
   │     ├─► S3: PII-tokenized + encrypted body, TTL 7-30d, tenant DEK                  │
   │     ├─► Token Vault (isolated): token → encrypted PII map                          │
   │     ├─► Graph API: clawback (move to Quarantine folder in customer mailbox)        │
   │     └─► Customer-side delivery:                                                    │
   │            ├─► SIEM webhook (Splunk HEC, Sentinel, Sumo, Datadog, Elastic)         │
   │            ├─► Email digest                                                        │
   │            ├─► Slack / Teams                                                       │
   │            └─► Buzzmail Dashboard (CloudFront + S3 + React)                        │
   └────────────────────────────────────────────────────────────────────────────────────┘

   Crypto everywhere: KMS holds per-tenant CMK → wraps per-tenant DEK.
                      All persisted PII tokenized; all persisted blobs DEK-encrypted.
                      Plaintext mail never persists outside worker RAM.
─────────────────────────────────────────────────────────────────────────────────────────
```

### Data residency

- **Inside sa-east-1 only**: API Gateway, Lambda, Fargate, RDS, ElastiCache, S3, KMS, SQS, EventBridge.
- **Cross-region (still inside AWS)**: Bedrock inference may route to us-east-1/us-west-2 via cross-region inference profile. Documented in DPA as AWS sub-processing.
- **External processors disclosed in DPA**: Hatching Triage (sandbox, optional).

### Detection pipeline (per message)

| Stage | Component | Budget | When it runs |
|---|---|---|---|
| 0 | Redis cache lookup | <5ms | Always; targets 30–50% hit on bulk/repeat |
| 1 | MQL rule engine | 5–30ms | Always; can short-circuit verdict or contribute features |
| 2 | Sender-graph lookup + small classifier (Bedrock Haiku as the classifier role for v1) | 100–400ms | Always |
| 3 | LLM deep analysis (Bedrock Claude Sonnet/Opus) | 1.5–3s | Only ~5%, when prior stages flag suspicious |
| 4 | Sandbox detonation (Hatching Triage v1, self-host Playwright later) | 30–120s | Only ~1%, attachments/URLs that warrant; runs async, post-clawback |

**Target end-to-end latency:** P50 <5s for verdict + clawback; P95 <10s. P99 bounded by Microsoft's notification delivery (sometimes 10–30s — out of our control).

**Race-window mitigation:** for Stage 3 (LLM), use a soft-hold pattern — move the message to a hidden folder before LLM completes. Final verdict either promotes to quarantine or restores to inbox.

### Verdict event schema (sketch)

Aligned with Elastic Common Schema (ECS) for SIEM compatibility, with `buzzmail.*` namespace for product-specific fields:

```json
{
  "verdict": "phish",
  "category": "social_engineering",
  "confidence": 0.94,
  "buzzmail": {
    "triggers": [
      { "type": "rule", "id": "br-boleto-new-domain-001" },
      { "type": "graph", "signal": "first_contact_pair" },
      { "type": "llm", "claims": {
          "payee_token": "<PERSON_4f1>",
          "amount_brl": 12500,
          "account_token": "<ACCT_b40>",
          "urgency": "high"
      }}
    ],
    "vip_context": { "recipient_is_vip": true },
    "graph_message_id": "AAMkAG...",
    "internet_message_id": "<abc@...>"
  }
}
```

---

## Data protection model

The product claim Buzzmail commits to: **"infra breach ≠ readable client data leak."** Because encryption-at-rest with KMS does not protect against application-level breach (RCE, stolen IAM creds, supply chain) — the app holds the keys.

### Operation order, per message

1. Fetch full plaintext + attachments from Graph into worker RAM.
2. Run rules + LLM + classifier on **plaintext** (full context for detection).
3. PII detector identifies all spans (Microsoft Presidio + custom BR recognizers).
4. Each PII value → deterministic per-tenant token: `token = HMAC(tenant_secret, value)`.
5. Token vault stores `token → encrypt(value, vault_key)` if new.
6. Body rewritten with tokens.
7. Encrypt tokenized body with tenant DEK → write to S3 with 7–30d lifecycle.
8. Discard plaintext from RAM.

### Layered defense

| Layer | What | Defeats |
|---|---|---|
| A | PII tokenization in worker RAM, before persistence | App-level breach reads tokens, not PII |
| B | Per-tenant DEK encrypts tokenized body in S3 | KMS-less DB exfiltration |
| C | Token vault isolated (separate AWS account or strict VPC + own KMS + immutable audit) | Single-component breach |
| D | App-level access controls: reason-tagged unwraps, rate limits, anomaly alerts, hardware-token break-glass | Insider abuse / RCE drift |
| E | "Show original" prefers re-fetch from M365 via Graph over local decrypt | Removes a class of risk entirely |

### PII detectors (Brazil-focused)

- **CPF** — regex + checksum
- **CNPJ** — regex + checksum
- **PIX keys** — all 5 formats: email, phone, CPF, CNPJ, random UUID-ish
- **Boleto linha digitável** — 47-digit segmented format
- **BR phone** — `+55`, mobile/landline patterns
- **Bank/agência/conta** — heuristics paired with bank name proximity
- **CEP** — `\d{5}-\d{3}`
- **Names, addresses, organizations** — Presidio + spaCy PT-BR NER

**Important nuance:** distinguish customer PII (tokenize) from attacker IOCs (keep plaintext for IOC sharing and SOC triage).

### Breach scenarios

| Scenario | What attacker reads |
|---|---|
| Stolen RDS snapshot / S3 bucket leak (no AWS creds) | KMS ciphertext only. ✅ |
| RDS + tenant KMS compromised | Tokenized body — no specific customer PII. ✅ |
| Above + token vault compromised | PII reconstructable, but vault has separate IAM/KMS/audit; bulk-unwrap alerts within minutes. ⚠️ |
| App server RCE | Can request unwraps one at a time; rate limits + anomaly alerts catch mass exfil. ⚠️ |
| Total root-everywhere compromise | Unsurvivable for any SaaS. ❌ |

---

## M365 integration

### Entra app

- Multi-tenant (`signInAudience: AzureADMultipleOrgs`)
- Application permissions only — no delegated/user tokens
- Certificate credential (not client secret)
- Publisher Verification before first customer; full M365 Certification deferred until ~10–20 customers

### Required permissions

| Permission | Type | Purpose |
|---|---|---|
| `Mail.Read` | Application | Read mail in scoped mailboxes |
| `Mail.ReadWrite` | Application | Move messages to quarantine folder |
| `MailboxSettings.Read` | Application | User settings, time zone, language |
| `User.Read.All` | Application | Mailbox owners, job titles for VIP |
| `Directory.Read.All` | Application | Manager hierarchy for VIP |
| `Group.Read.All` | Application | Distribution lists, exec groups |
| `MailboxFolder.Read.All` | Application | Folder structure (find/create quarantine folder) |
| `IdentityRiskyUser.Read.All` | Application (optional, E5/P2) | Sign-in risk for ATO |
| `AuditLog.Read.All` | Application (optional) | Sign-in events for ATO |

Optional permissions are gated at consent — customers without E5/P2 still onboard cleanly.

### Mailbox scoping

**RBAC for Applications** (Exchange Online, replacing the deprecated `New-ApplicationAccessPolicy`). Customer admin runs a one-line PowerShell snippet at onboarding to scope Buzzmail to specific mailboxes/groups/departments. Buzzmail handles 403 responses gracefully as "out of scope."

This is a sales feature: most ICES vendors don't surface mailbox scoping well. Default it for trial/pilot customers.

### Change notifications (webhooks)

- Subscribe per-user to `/users/{id}/mailFolders('inbox')/messages` (per-user maps cleanly to RBAC scopes).
- Subscription max lifetime ~70 hours (4230 minutes); background renewer runs 1–2h before expiry.
- Lifecycle notifications subscribed to a separate channel — `subscriptionRemoved`, `missed`, `reauthorizationRequired`. Without these, you silently miss mail.
- `includeResourceData: false` for v1 (notification carries ID; worker fetches message). Switch to `true` later for ~100–300ms latency win once stable.

### Webhook handler

- API Gateway → Lambda (validate HMAC clientState, return validationToken on subscription create handshake) → SQS in <500ms → Fargate worker pulls and processes.
- Idempotency keyed on `internetMessageId` in Redis with short TTL.

### Per-message Graph fetch

```
GET /users/{userId}/messages/{messageId}
  ?$select=id,internetMessageId,subject,
           from,sender,toRecipients,ccRecipients,bccRecipients,replyTo,
           receivedDateTime,sentDateTime,
           hasAttachments,importance,
           body,bodyPreview,
           internetMessageHeaders,
           conversationId,conversationIndex,
           categories,parentFolderId,webLink
  &$expand=attachments
```

### Clawback action

```
POST /users/{userId}/messages/{messageId}/move
{ "destinationId": "{quarantineFolderId}" }
```

Soft-hold uses a hidden folder (`PR_ATTR_HIDDEN` extended property) for the LLM tier; final verdict either promotes to quarantine or restores to inbox.

### Onboarding bootstrap

1. List in-scope mailboxes (respects RBAC).
2. Pull org structure → derive VIP candidates → admin reviews.
3. Backfill 30–90d of message metadata (NOT bodies) to seed sender-recipient graph baseline.
4. Create per-mailbox change-notification subscriptions, staggered to avoid throttling.
5. Quarantine folder is created lazily on first need.

### Throttling

Default ~10k requests / 10 min / app / tenant. Mailbox-level tighter. Use `$select`, `$expand`, `$batch` (up to 20 ops per call). Honor `Retry-After`. Track per-tenant rate in Redis. Bootstrap is the highest-risk throttle event — concurrency-limited per tenant.

### Edge cases handled from day one

- Message deleted before processing (404 — log, drop).
- Message moved by user/Outlook rule before clawback (search by `internetMessageId`).
- Shared mailboxes, external/guest users.
- IRM-protected / encrypted messages (skip with clear log; can't read).
- Plus-addressing and aliases (normalize for sender hashes).
- Unicode display name attacks (compute normalized form for VIP comparison).

---

## Detection rule engine

### MQL (Sublime Security syntax)

- Adopt MQL syntax verbatim so the open-source community rule library at `github.com/sublime-security/sublime-rules` transfers in on day one.
- Build an in-house MQL interpreter for v1 supporting a subset: string/regex ops, header access, attachment metadata, link extraction, sender-history lookups, boolean logic, per-rule timeout (~50ms).
- **Custom Brazilian predicates** are where Buzzmail differentiates: `boleto.is_valid_cnpj()`, `boleto.payee_matches_issuer()`, `pix.contains_key()`, `vip.is_target()`, `graph.first_contact()`.
- Rule pack: auto-import the public Sublime rules with curated tags, plus Buzzmail-curated BR rule library.
- Customer-authored rules are evaluated tenant-locally; no arbitrary code execution; no network calls from rules.
- Rule test/backtest harness against historical mail (metadata only — bodies need same data-protection treatment).

### LLM tier (Bedrock Claude)

- **Prompt caching** (90% off cached, 25% surcharge to write) — amortizes after ~3 reads. Static prompt structure (instructions, schema, examples) cached.
- **Batch API** (50% off, ~24h SLA) — for low-confidence-suspicious tier where same-day verdict suffices.
- **Tier**: Haiku 4.5 first-pass → Sonnet 4.6 ambiguous → Opus 4.7 only for VIP-targeted high-stakes. Target ratio 90/9/1.
- **PDF support** — send boleto PDF directly to Claude; no OCR pipeline. Big win for invoice fraud.
- **Tool use / structured output** — force model to return verdict schema as a typed object.
- **Citations** — when verdict says "asks for payment to a new account," it can point at the source span.

### Sandbox

- **MVP**: Hatching Triage API.
- **Later**: self-hosted Playwright cluster on Fargate Spot for URL detonation with realistic fingerprint (residential IP via proxy provider, BR geo, real browser, JS execution, cookies). Critical for conditional payloads.
- Self-host CAPE/Cuckoo for advanced attachment analysis later.

---

## Tech stack

| Layer | Choice | Rationale |
|---|---|---|
| Cloud | AWS sa-east-1 | BR data residency |
| Compute | Fargate Spot, ARM Graviton | Spot pricing + ARM efficiency |
| Webhook | API Gateway + Lambda | Spiky traffic, pay per invoke |
| Queue | SQS Standard | Durable |
| DB | RDS Postgres (Multi-AZ) | Tenant data, baselines, verdicts metadata, MQL rules; row-level security + per-tenant DEK on sensitive cols |
| Cache | ElastiCache Redis | Dedup, known-good cache, rate limits |
| Object | S3 (encrypted, lifecycle) | Tokenized bodies, sandbox results |
| Keys | KMS, per-tenant CMK | Wraps per-tenant DEK |
| LLM | Bedrock Claude (Haiku/Sonnet/Opus) | Cross-region inference profile keeps data inside AWS |
| Sandbox | Hatching Triage (v1) | No infra to manage at MVP |
| PII detection | Microsoft Presidio + custom BR recognizers + spaCy PT-BR NER | Apache 2.0, in-process, free |
| Frontend | React on CloudFront + S3 | Static SPA |
| Auth | Cognito + "Sign in with Microsoft" | Free, low-friction for M365 customers |
| Observability | CloudWatch + Grafana Cloud free tier | No PII in logs (tokenization layer enforces this) |
| SIEM delivery | Outbound webhook adapter | Splunk HEC, Sentinel, Sumo, Datadog, Elastic — all JSON over HTTPS |

### Multi-tenant Postgres model

Shared schema with `tenant_id` partition keys + row-level security (`pg_rls`) + per-tenant DEK on sensitive columns. Schema-per-tenant reserved for larger deployments.

---

## Open threads

These are the threads not yet pulled:

1. **Data model** — concrete tables/schemas for tenants, verdicts, baselines, tokens; RLS policies; per-tenant DEK column-level encryption pattern.
2. **MQL interpreter design** — minimum viable subset, custom predicates for BR, backtest harness architecture, rule sandboxing.
3. **Frontend / dashboard scope** — minimum viable analyst UI, "show original" UX, rule editor.
4. **Compliance roadmap** — Microsoft Publisher Verification, full M365 Certification, LGPD DPA template.

---

## Decision log

Key architectural decisions:

- **MVP scope**: M365 only. Google Workspace deferred to v2. Connector layer abstracted for future addition.
- **Delivery model**: post-delivery clawback via Graph (target P50 <5s).
- **Detection layering**: customer-authored MQL rules as a first-class feature alongside LLM, not just LLM.
- **VIP / exec mapping**: first-class feature, auto-derived from Entra org structure with manual overrides.
- **Communication graph baseline per tenant**: backfill 30–90d of metadata at onboarding to seed.
- **Cloud + region**: AWS sa-east-1 for BR data residency.
- **Storage of bodies**: ARE stored, but tokenized + per-tenant DEK encrypted + isolated token vault. Default 7–30d retention.
- **LLM provider**: Anthropic via AWS Bedrock (cross-region inference profile). Aggressive prompt caching, Batch API for low-confidence-suspicious tier.
- **PDF analysis**: Claude's native PDF support — no OCR pipeline.
- **Sandbox**: Hatching Triage for v1; self-hosted Playwright later.
- **Rule engine**: MQL syntax (Sublime Security), in-house interpreter, BR-specific custom predicates.
- **PII detection**: Microsoft Presidio + custom BR recognizers + spaCy PT-BR NER.
- **Privacy posture**: "infra breach ≠ readable client data leak" — defended via tokenization-before-persistence, isolated vault, app-level access controls, re-fetch-from-M365 preferred over local decrypt.
- **Entra app**: multi-tenant, application permissions only, certificate credential.
- **Subscription model**: per-user change notifications on inbox/messages, lifecycle notifications subscribed, `includeResourceData: false` for v1.
- **Webhook**: API Gateway + Lambda → SQS → Fargate worker, idempotent on `internetMessageId`.
- **Mailbox scoping**: RBAC for Applications (PowerShell snippet provided at onboarding).
- **Multi-tenant DB**: shared schema + RLS + per-tenant DEK on sensitive columns; schema-per-tenant reserved for enterprise.
- **Auth**: Cognito + "Sign in with Microsoft."
- **Observability**: CloudWatch + Grafana Cloud free tier; no PII in logs.

---

## Glossary

- **ATO** — Account Take Over. Phishing from a legitimately compromised mailbox.
- **BEC** — Business Email Compromise. Wire/payment fraud via impersonation or ATO.
- **Boleto** — Brazilian printable payment slip with a 47-digit linha digitável; common BR fraud vector.
- **CEF / ECS** — Common Event Format (ArcSight) / Elastic Common Schema. Event field standards for SIEM.
- **CMK / DEK** — Customer Master Key (in KMS) / Data Encryption Key (wrapped by CMK, used to encrypt data).
- **CNPJ** — Brazilian company tax ID, with checksum.
- **CPF** — Brazilian individual tax ID, with checksum.
- **DPA** — Data Processing Agreement (LGPD/GDPR contract artifact).
- **ICES** — Integrated Cloud Email Security. The category of API-based, post-delivery email security tools.
- **IOC** — Indicator of Compromise (URL, hash, domain, IP).
- **LGPD** — Lei Geral de Proteção de Dados (Brazilian data protection law).
- **MQL** — Message Query Language (Sublime Security's open detection rule syntax).
- **PIX** — Brazilian instant payment system; "PIX keys" can be email/phone/CPF/CNPJ/random UUID.
- **RBAC for Applications** — Exchange Online's app-permission scoping mechanism.
- **SOC / MSS** — Security Operations Center / Managed Security Services.
