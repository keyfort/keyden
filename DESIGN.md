# Design Doc: [Codename TBD] — Credential Governance for the Agentic Workforce

**Status**: Draft v2 — repositioned as a product
**Author**: Gowtham
**Date**: December 2026

---

## 1. The Product (one sentence)

> **The identity and access layer for the agentic workforce — every credential every AI agent touches is known, scoped, expiring, and auditable, and no single party can ever reconstruct your crown-jewel keys.**

We are NOT a "Vault replacement." We are NOT an "MPC secrets manager." We are the system a CISO buys when they ask: *"What can our AI agents actually do, and how do we prove it?"*

## 2. The Problem We're Actually Solving

Companies are deploying AI agents faster than they can govern them. Agents need credentials to act — API keys, cloud roles, database access — and today the only options are:

- Hand agents **raw, standing secrets** (the default — and the breach vector), or
- Nothing — agents stay in pilots because security won't approve them (88% of orgs are using/planning agents; only 37% have passed pilots, per Descope's 2025 survey).

The result: **unmanaged credential sprawl at machine speed.** One industry data point: a single laptop was found running 4 AI coding agents holding 88 credentials across 12 services (Palo Alto Networks' Clutch acquisition announcement, Dec 2026).

The buyer pain is concrete and current: *"I don't know what credentials our agents hold, what they can reach, or how to kill access at 2am."*

> Industry data point: Palo Alto Networks reported one laptop running 4 AI coding agents holding **88 credentials across 12 services** — see their [Clutch Security acquisition announcement](https://runtimewire.com/article/palo-alto-networks-signs-definitive-deal-to-buy-clutch-security-and-bring-ai).

## 3. Why Now

- **Agent identity is the fastest-growing security category**: [NewCore](https://techcrunch.com/2026/06/15/ai-agents-are-becoming-employees-newcore-emerges-with-66m-to-give-them-identities/) ($66M @ $300M), [Oak](https://www.oak.id/blog/oak-comes-out-of-stealth) ($60M, Accel/Greylock), Palo Alto [acquiring Clutch Security](https://runtimewire.com/article/palo-alto-networks-signs-definitive-deal-to-buy-clutch-security-and-bring-ai), [ModelCop](https://www.prnewswire.com/news-releases/modelcop-launches-ai-agent-security-platform-targets-25b-machine-identity-market-302817714.html), [Descope Agentic Identity Hub](https://www.descope.com/press-release/agentic-identity-hub-2.0), [Akeyless Runtime Authority](https://www.akeyless.io/blog/akeyless-vs-cyberark/), [Infisical Agent Vault](https://infisical.com/platform/secrets-management) — all shipped/funded in 2026.
- **Market consolidation created the opening**: [IBM–HashiCorp ($6.4B)](https://www.mordorintelligence.com/industry-reports/secrets-vault-software-market), [Palo Alto–CyberArk ($25B)](https://www.cisotribune.com/vendors/compare/akeyless-vs-cyberark). Enterprise buyers now fear platform dependency and price hikes — and want an independent, auditable alternative.
- **The trigger event is live**: every company that deployed agents in the last two quarters has this problem *now*, before procurement cycles even start.
- **Category analyst coverage**: [KuppingerCole Leadership Compass — Enterprise Secrets Management](https://www.kuppingercole.com/research/lc80984/enterprise-secrets-management) (Dec 2026) frames AI agents as "a distinct and rapidly growing class of secret users" — useful third-party language for the pitch.

## 4. What We're NOT Building

- Not a Vault clone — no PKI engine, no policy DSL, no human PAM.
- Not "secrets storage with extra steps" — storage is table stakes; governance is the product.
- Not leading with MPC or post-quantum — those are the trust layer and roadmap, not the pitch.
- No dashboard-heavy UI in Phase 1 — CLI + API first.

## 5. Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     AGENTIC WORKFORCE                        │
│   AI agents · CI/CD jobs · K8s workloads · service accounts  │
└──────────────┬──────────────────────────┬───────────────────┘
               │ workload identity        │ scoped request
               ▼                          ▼
┌─────────────────────────────────────────────────────────────┐
│              CREDENTIAL BROKER (open source)                 │
│  • authenticates workload (SPIFFE/SPIRE, cloud IAM, OIDC)   │
│  • evaluates policy: who, what, env, when, approval chain   │
│  • injects credential at proxy boundary OR brokers the call │
│  • emits audit event for every access                      │
└──────┬───────────────┬───────────────┬───────────────┬──────┘
       │               │               │               │
       ▼               ▼               ▼               ▼
┌────────────┐  ┌────────────┐  ┌────────────┐  ┌────────────┐
│ AWS SM/Git │  │ GCP SM     │  │ Azure KV   │  │ Native     │
│ Hub/Vault  │  │            │  │            │  │ Vault (P2) │
│ (external) │  │            │  │            │  │            │
└────────────┘  └────────────┘  └────────────┘  └────────────┘
                                                  ▲
                                    ┌─────────────┴───────────┐
                                    │  CUSTODY NODES (P2+)    │
                                    │  Shamir t-of-n shares  │
                                    │  → MPC ops (P4)         │
                                    │  → PQC algorithms (P4)  │
                                    └─────────────────────────┘
```

### 5.1 Components

| Component | Responsibility | Phase |
|---|---|---|
| **Broker** | Workload authN/Z, credential injection, audit, policy | 1 |
| **Agent Registry** | Every agent identity: owner, purpose, credentials held, blast radius | 2–3 |
| **Connectors** | AWS SM, GCP SM, Azure KV, GitHub, Vault, CI systems | 1 |
| **Native Vault** | Secret store w/ threshold custody | 3 |
| **Custody Nodes** | Key shares; Shamir (P3) → MPC (P4) | 3–4 |
| **Control Plane** | Discovery, unified policy, governance UI, SIEM streaming | 3 |
| **CLI/SDKs** | Developer experience — the adoption engine | 1 |

## 6. The Phases (product milestones, not just engineering)

### Phase 0 — Validation (4–8 weeks)
- 15–20 interviews with security/platform leads at companies that deployed agents in the last 6 months.
- Landing page + waitlist. Target: 50 qualified signups.
- **Checkpoint**: confirmed pull — prospects describe the "what can our agents touch" pain unprompted.

### Phase 1 — Secretless Broker MVP (3–6 months)
- Broker + connectors (AWS SM, GCP SM, Azure KV, GitHub, Vault).
- Workload identity auth (K8s SA tokens, cloud IAM, OIDC, SPIFFE).
- Credential injection at proxy boundary; audit log; CLI + 2 SDKs.
- Open-source launch (Apache-2.0 or MIT).
- **Checkpoint**: 3+ design partners running it on real agent/CI workloads; community traction (GitHub stars, Discord activity).
- **Product sold**: "Your agents never hold raw credentials."

### Phase 2 — Agent Governance (6–12 months)
- **Agent Registry**: discover every agent identity, map credentials held → systems reachable (blast-radius graph).
- Policy engine v2: JIT access, approval chains, environment scoping.
- **Kill switch**: revoke an agent's entire credential surface in one action.
- First paid tier: governance dashboard + audit streaming.
- **Checkpoint**: first paying customer; NPS from design partners; agent registry finds unmanaged credentials in their env (the "holy shit" demo).
- **Product sold**: "Know and control every credential your agents hold."

### Phase 3 — Native Vault + Threshold Custody (12–18 months)
- Native encrypted secret store.
- **Shamir t-of-n key custody**: customer deploys N nodes across their own clouds/VPCs; no single node (including ours) reconstructs the key.
- Protocol spec published; external crypto review/audit.
- **Checkpoint**: audit complete; first custody-tier customer (regulated/crypto).
- **Product sold**: "The only vault where no single node — including ours — can leak your keys."

### Phase 4 — Control Plane + Cryptographic Frontier (18+ months)
- Unified discovery across all cloud secret stores; rotation orchestration; orphan cleanup.
- **Full MPC operations**: threshold signing/decryption for crown-jewel keys.
- **Post-quantum algorithms** (NIST ML-KEM, ML-DSA/SLH-DSA) in custody + TLS layers — enabled by crypto-agility built in from Phase 3.
- Vertical wedge: pick ONE (crypto custody / health / finance).
- **Checkpoint**: category leadership in chosen vertical; enterprise contracts at scale.

## 7. Cryptography Roadmap (explicit)

| Primitive | When | Why |
|---|---|---|
| Standard TLS + AES-256-GCM at rest | Phase 1 | Table stakes |
| **Crypto-agility layer** (algorithm IDs, pluggable primitives) | Phase 3 design, mandatory | Retrofitting agility is brutal; cheap now |
| **Shamir secret sharing** (t-of-n custody) — [Shamir 1979, "How to Share a Secret"](https://dl.acm.org/doi/10.1145/359168.359176) | Phase 3 | 90% of the security story, 10% of MPC complexity |
| **Threshold signatures / MPC ops** — [GG18/GG20 ECDSA threshold signing](https://eprint.iacr.org/2019/1149), [BLS threshold signatures](https://datatracker.ietf.org/doc/draft-irtf-cfrg-bls-signature/) | Phase 4 | Crown-jewel tier: sign/decrypt without reconstruction |
| **Post-quantum** — NIST [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final), hybrid mode per [IETF draft-ietf-tls-hybrid-design](https://datatracker.ietf.org/doc/draft-ietf-tls-hybrid-design/) | Phase 4 | Sales checkbox + long-lived key protection; NOT urgent for rotating secrets |

**PQC honesty**: secrets rotate, so harvest-now-decrypt-later matters less than for data-at-rest products. PQC earns its place in Phase 4 as (a) custody/signing for long-lived keys, (b) an RFP checkbox, (c) future-proofing. We design for it now; we ship it when buyers ask. Market context: [Fortanix added NIST PQC support to its HSM in Dec 2025](https://www.mordorintelligence.com/industry-reports/secrets-vault-software-market) — the checkbox already exists in RFPs.

## 8. Threat Model

| Attacker | Phase 1 (Broker) | Phase 3+ (Custody) |
|---|---|---|
| Leaked `.env` / CI secret | Prevented — never touches disk | Prevented |
| Compromised agent/workload | Scoped, expiring access only | Same |
| Stolen workload token | Bounded by TTL + policy | Same |
| Rogue admin, root on one node | n/a | One share — nothing usable |
| Cloud provider compromise | Self-hosted broker unaffected | Needs t-of-n across clouds |
| Our company goes rogue | Open source, self-hostable | Cannot reconstruct keys — nodes are customer's |
| Broker memory dump | Plaintext transient in mem — accepted, mitigated (no persistence, short TTL) | Same |

## 9. Business Model

- **Free/open**: Broker + basic registry (self-hosted, permissive license). Adoption engine.
- **Paid — Governance** (~$20–40/agent/mo or platform tiers): registry, blast-radius, JIT approvals, kill switch, audit streaming, SIEM integration.
- **Paid — Custody** (premium): threshold-split key custody, self-hosted nodes, compliance evidence.
- **Enterprise**: SSO/SCIM, approval workflows, SLA, dedicated support, PQC/MPC tier.
- **Avoid per-identity pricing as primary meter** — it punishes the agent use case we're targeting. Platform/usage tiers instead.

## 10. Positioning by Phase

| Phase | Statement | Framed against |
|---|---|---|
| 1 | "Secretless access for AI agents — open source" | Akeyless Runtime Authority, Infisical Agent Vault |
| 2 | "Know every credential your agents hold — and kill them all in one click" | Spreadsheets + panic; Idira/Conjur complexity |
| 3 | "The only vault where no single node can leak your keys" | Vault trust-us unseal, Akeyless proprietary split-key |
| 4 | "Auditable, post-quantum-ready cryptographic custody" | Fortanix, cloud HSMs |

## 11. Competitive Reality Check

| Player | Their angle | Our edge |
|---|---|---|
| **Akeyless** — [pricing](https://www.akeyless.io/pricing/), [CVE-2026-86465](https://shouldiuse.io/r/akeyless) | Split-key custody + agent brokering, closed, quote-priced | Open + auditable crypto; transparent pricing; agent-first DX |
| **Infisical** — [pricing](https://infisical.com/pricing), [review](https://www.modern-datatools.com/tools/infisical) | MIT OSS secrets, great DX, Agent Vault | We go deeper on agent governance + custody; attack their per-identity pricing |
| **NewCore/Oak** | Agent identity platforms, VC-funded | They do identity governance; we do identity + credential custody + secretless access in one |
| **Vault/Conjur** — [Conjur review](https://faun.dev/toolbox/cyberark-conjur/review/), [2025 pre-auth RCE disclosure](https://www.openwall.com/lists/oss-security/2025/08/08/1/1) | Incumbent machine identity | Operational weight, memory-resident keys, no agent-native story |

**Honest risk**: Infisical ships fast and could add custody. Our moat = the protocol (broker spec + custody design) + installed agent base + enterprise compliance surface — not any single feature.

**Workload identity standards we'll build on**: [SPIFFE/SPIRE](https://spiffe.io/) for workload identity, [in-toto](https://in-toto.io/) for supply-chain attestations, [OpenID Connect](https://openid.net/developers/how-connect-works/) for federated auth.

## 12. Risks

1. **Distribution > technology.** Security sales cycles are 9–18 months; plan PLG via OSS → enterprise motion.
2. **Crowded category.** Agent identity is hot — differentiation must be execution speed + the custody story, not the concept.
3. **Crypto credibility requires people.** Phase 3 needs a cryptographer (co-founder or early hire) + external audit ($100K+).
4. **"Auditable crypto" is invisible to most buyers** — it's a closing argument for regulated deals, not the opener.
5. **Team depth**: needs distributed systems + security engineering; solo founder needs co-founder before raising.

## 13. Open Questions (Phase 0 outputs)

- [ ] Which agent vertical first: coding agents (Cursor/Claude Code/Codex — highest credential sprawl) vs production agents?
- [ ] Self-hosted-first or hosted-first GTM?
- [ ] OSS license: MIT vs Apache-2.0 vs BSL?
- [ ] Do we need a cryptographer co-founder before Phase 3? (Almost certainly yes.)
- [ ] Target: mid-market (fast, less crypto scrutiny) → regulated enterprise (slow, needs custody)?

---

## References

**Market & competitors**
- [TechCrunch — NewCore emerges with $66M for agent identities (Jun 2026)](https://techcrunch.com/2026/06/15/ai-agents-are-becoming-employees-newcore-emerges-with-66m-to-give-them-identities/)
- [Oak — $60M seed for AI-native identity OS (Jul 2026)](https://www.oak.id/blog/oak-comes-out-of-stealth)
- [RuntimeWire — PAN definitive agreement to acquire Clutch Security (Dec 2026)](https://runtimewire.com/article/palo-alto-networks-signs-definitive-deal-to-buy-clutch-security-and-bring-ai)
- [PR Newswire — ModelCop launches AI agent security platform (Jul 2026)](https://www.prnewswire.com/news-releases/modelcop-launches-ai-agent-security-platform-targets-25b-machine-identity-market-302817714.html)
- [Descope — Agentic Identity Hub 2.0 (Jan 2026)](https://www.descope.com/press-release/agentic-identity-hub-2.0)
- [KuppingerCole — Leadership Compass: Enterprise Secrets Management (Dec 2026)](https://www.kuppingercole.com/research/lc80984/enterprise-secrets-management)
- [Mordor Intelligence — Secrets Vault Software Market Report](https://www.mordorintelligence.com/industry-reports/secrets-vault-software-market)
- [CISO Tribune — Akeyless vs CyberArk comparison](https://www.cisotribune.com/vendors/compare/akeyless-vs-cyberark)
- [Token Security — CyberArk alternatives for NHI/agent security (Oct 2026)](https://www.token.security/blog/compare-cyberark-alternatives-nhi)

**Product/pricing sources**
- [Akeyless pricing](https://www.akeyless.io/pricing/) · [Akeyless review roundup](https://shouldiuse.io/r/akeyless)
- [Infisical pricing](https://infisical.com/pricing) · [Infisical architecture review](https://safeguard.sh/resources/blog/infisical-open-source-secrets-platform) · [Infisical plan analysis](https://www.modern-datatools.com/tools/infisical)
- [CyberArk Conjur review — FAUN.dev](https://faun.dev/toolbox/cyberark-conjur/review/) · [Conjur vs Akeyless vs CodeZero for K8s](https://www.decryptiondigest.com/blog/codezero-vs-cyberark-conjur-vs-akeyless-kubernetes-secrets-management)

**Security research**
- [OpenWall oss-security — Conjur pre-auth RCE chain disclosure (Aug 2025)](https://www.openwall.com/lists/oss-security/2025/08/08/1/1)

**Cryptography foundations**
- [Shamir, "How to Share a Secret" (1979)](https://dl.acm.org/doi/10.1145/359168.359176)
- [GG18/GG20 threshold ECDSA — IACR ePrint 2019/1149](https://eprint.iacr.org/2019/1149)
- [BLS Signatures — CFRG draft](https://datatracker.ietf.org/doc/draft-irtf-cfrg-bls-signature/)
- [NIST FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) · [FIPS 205 — SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [IETF — Hybrid key exchange for TLS](https://datatracker.ietf.org/doc/draft-ietf-tls-hybrid-design/)

**Standards we'll build on**
- [SPIFFE/SPIRE — workload identity](https://spiffe.io/) · [in-toto — supply-chain attestations](https://in-toto.io/) · [OpenID Connect](https://openid.net/developers/how-connect-works/)

---

*This doc is the living source of truth. Update it after every customer interview and design-partner milestone. Re-verify competitor links quarterly — this market moves monthly.*
