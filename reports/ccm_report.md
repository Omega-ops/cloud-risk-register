# ArkaPay GRC - Continuous Controls Monitoring Report

- Review date: 2026-12-17
- System: ArkaPay Technologies - ArkaCheckout, ArkaShield AI, ArkaKYC (India, Singapore, EU)
- Method: Likelihood (1-5) x Impact (1-5). Bands: 1-4 Low, 5-9 Medium, 10-15 High, 16-25 Critical. Inherent score assumes no controls. Residual score assumes the mapped controls operate as designed. The Python CCM step re-rates each residual score when a mapped control fails a live check.
- Control catalog: ArkaPay Control Catalog v2 (2026-12-17)
- Evidence: 10 files from `evidence/snapshots/2026-12-18` (collection mode: sample)

## Scope, boundaries, and assets

| Trust zone | Components | Trust level |
|---|---|---|
| A - Public edge | API Gateway and WAF, Auth Service / OIDC, Merchant portals, ArkaCheckout SDK, ArkaShield scoring API | Open internet, licensed partner clients, and customer clients |
| B - Application | Ledger and payments services, ArkaShield inference service, ArkaKYC verification service, Reconciliation workers, Kafka event bus | Private subnets and Kubernetes namespaces; no direct internet ingress |
| C - Data and crypto | RDS ledger and KYC stores (3 regions), S3 KYC vaults, statements, and settlement logs, KMS customer-managed keys, Secrets manager | Private subnets, restricted security groups, encryption with customer-managed keys |
| D - Build, operations, and AI | GitHub Enterprise and CI/CD, ECR container registry, IAM roles and Okta admin plane, CloudTrail, log archive, and SIEM, AI training data, data-science buckets, and model registry, Snowflake analytics warehouse | Engineering staff, contractors, and automated deploy roles |

| Asset | Name | Zone |
|---|---|---|
| A1 | API Gateway and WAF | A |
| A2 | Auth Service / Okta tenant and OIDC | A, D |
| A3 | Merchant portals and ArkaCheckout SDK | A |
| A4 | ArkaShield AI scoring and agentic triage service | B, D |
| A5 | ArkaKYC verification service and OCR pipeline | B |
| A6 | Ledger and payments services, container images | B |
| A7 | RDS PostgreSQL ledger and KYC stores (3 regions) | C |
| A8 | S3 KYC vaults and statement buckets (3 regions) | C |
| A9 | AI training data, data-science S3 buckets, model registry | C, D |
| A10 | KMS keys and secrets | C |
| A11 | GitHub Enterprise org (48 repos), CI/CD, ECR | D |
| A12 | Okta identities, admin accounts, IAM roles | D |
| A13 | CloudTrail, application audit logs, SIEM, log archive | D |
| A14 | Snowflake analytics warehouse (eu-central-1, ap-southeast-1) | D |

**Risk appetite**

- **Critical:** Not accepted. Requires treatment plan and CISO/CEO sign-off.
- **High:** Not accepted for Tier 1 data. Requires treatment with owner and due date.
- **Medium:** Accepted with treatment. Reviewed quarterly.
- **Low:** Accepted. Reviewed annually.

## 1. Executive summary

| Metric | Result |
|---|---|
| CCM checks | 23 total, **8 PASS**, **15 FAIL** |
| Automated controls | 7 PASS, 15 FAIL |
| Manual controls (not covered by CCM) | 5 |
| Risks in register | 18 across 3 products and 3 regions |
| Residual risks rated Critical | 0 |
| Residual risks rated High | 11 |
| Residual risks rated Medium | 6 |
| Residual risks rated Low | 1 |
| Risks re-rated upward by failed checks | 17 of 18 |

**Read this first:** 15 checks fail. Those failures lift 17 residual risks to a higher band than the planned residual. The risk register alone understates exposure until these controls are fixed.

### Failing checks and required action

| Check | Control | Area | Finding |
|---|---|---|---|
| CCM-01 | C-01 | Identity and access | 2 shared or generic admin accounts: platform-admins@arkapay.example, okta-admin-shared@arkapay.example |
| CCM-02 | C-02 | Identity and access | 2 active accounts have no MFA: kiran.ext@contractor.arkapay.example, dinesh.ext@contractor.arkapay.example (2 of 240 active accounts in the full population) |
| CCM-03 | C-03 | Identity and access | 2 of 4 sampled contractor exits took longer than 24h |
| CCM-07 | C-06 | Data protection | bucket arkapay-kyc-images-staging (ap-southeast-1, staging) has encryption=none; bucket arkapay-staging-assets-eu (eu-central-1, staging) has encryption=none |
| CCM-08 | C-07 | Data protection | arkapay-kyc-images-staging (staging): not an approved KYC vault, unencrypted, no object lock; ds-kyc-images-temp (dev): not an approved KYC vault, unencrypted, no object lock |
| CCM-09 | C-08 | Data protection | bucket arkapay-payout-docs-eu declared eu-central-1 but located in ap-south-1 |
| CCM-10 | C-09 | Privacy | consent log is not exportable in an interoperable format (India bank blocker); erasure is manual (37 tickets last quarter, median 12 days); erasure does not cover backups |
| CCM-11 | C-10 | Privacy | 14 of 52 Singapore portals still have NRIC authentication enabled (cutoff Singapore PDPA NRIC authentication restriction effective 2027-01-01) |
| CCM-12 | C-11 | AI governance | auto_freeze has no documented human-override SLA (measured median override 55 min) |
| CCM-13 | C-12 | AI governance | merchant-risk-llm-v3 (EU): no model card, AI impact assessment missing |
| CCM-14 | C-13 | AI governance | fraud-score-v7-sg (SG): drift test 120 days ago, bias test 120 days ago, false-positive gap 3.8 points (limit 2.0) |
| CCM-16 | C-15 | Third-party risk | VeriDoc India: attestation expired on 2026-10-17 |
| CCM-17 | C-16 | Third-party risk | SingCloud Auth Pte. Ltd.: no breach-notification cascade clause, no breach notice time |
| CCM-18 | C-17 | Third-party risk | Shadow AI in use: NoteFlow AI |
| CCM-23 | C-22 | Resilience | arkapay-ledger-eu (eu-central-1) backup vault has no vault lock; last restore test was 150 days ago on 2026-07-20 (SLA 90 days, scope: arkapay-ledger-in only) |

## 2. CCM check results

| Check | Control | Area | Check | Evidence | Status | Result |
|---|---|---|---|---|---|---|
| CCM-01 | C-01 | Identity and access | No shared admin accounts; admin count within limit | `okta_identity.json` | **FAIL** | 2 shared or generic admin accounts: platform-admins@arkapay.example, okta-admin-shared@arkapay.example |
| CCM-02 | C-02 | Identity and access | MFA enrolled for every active account | `okta_identity.json` | **FAIL** | 2 active accounts have no MFA: kiran.ext@contractor.arkapay.example, dinesh.ext@contractor.arkapay.example (2 of 240 active accounts in the full population) |
| CCM-03 | C-03 | Identity and access | Contractor access revoked within 24 hours of end date | `okta_identity.json` | **FAIL** | 2 of 4 sampled contractor exits took longer than 24h |
| CCM-04 | C-04 | Identity and access | No active account dormant for more than 90 days | `okta_identity.json` | **PASS** | No dormant accounts; oldest sign-in is 88 days |
| CCM-05 | C-05 | Change management | All repositories protect the default branch and scan secrets | `github_org.json` | **PASS** | 48/48 repos have branch protection, signed commits, secret scanning and push protection |
| CCM-06 | C-05 | Change management | No open secret-scanning or critical code-scanning alerts | `github_org.json` | **PASS** | 0 open secret alerts, 0 open critical code alerts |
| CCM-07 | C-06 | Data protection | Production and staging storage is encrypted and not public | `aws_storage.json` | **FAIL** | bucket arkapay-kyc-images-staging (ap-southeast-1, staging) has encryption=none; bucket arkapay-staging-assets-eu (eu-central-1, staging) has encryption=none |
| CCM-08 | C-07 | Data protection | KYC images only stored or exported to approved encrypted vaults | `aws_storage.json` | **FAIL** | arkapay-kyc-images-staging (staging): not an approved KYC vault, unencrypted, no object lock; ds-kyc-images-temp (dev): not an approved KYC vault, unencrypted, no object lock |
| CCM-09 | C-08 | Data protection | Personal data stored in the declared region | `aws_storage.json` | **FAIL** | bucket arkapay-payout-docs-eu declared eu-central-1 but located in ap-south-1 |
| CCM-10 | C-09 | Privacy | Consent export and automated erasure work in all regions | `arkakyc_privacy.json` | **FAIL** | consent log is not exportable in an interoperable format (India bank blocker); erasure is manual (37 tickets last quarter, median 12 days); erasure does not cover backups |
| CCM-11 | C-10 | Privacy | No merchant portal uses NRIC numbers for lookup or authentication | `arkakyc_portals.json` | **FAIL** | 14 of 52 Singapore portals still have NRIC authentication enabled (cutoff Singapore PDPA NRIC authentication restriction effective 2027-01-01) |
| CCM-12 | C-11 | AI governance | Automated actions have a human-override SLA, API and tested kill switch | `arkashield_ai.json` | **FAIL** | auto_freeze has no documented human-override SLA (measured median override 55 min) |
| CCM-13 | C-12 | AI governance | Every production model has a model card and completed impact assessment | `arkashield_ai.json` | **FAIL** | merchant-risk-llm-v3 (EU): no model card, AI impact assessment missing |
| CCM-14 | C-13 | AI governance | Drift and bias tests run within 90 days and false-positive gap <= 2.0 | `arkashield_ai.json` | **FAIL** | fraud-score-v7-sg (SG): drift test 120 days ago, bias test 120 days ago, false-positive gap 3.8 points (limit 2.0) |
| CCM-15 | C-14 | AI governance | Agentic actions are rate-limited, logged with reason codes and have a tested kill switch | `arkashield_ai.json` | **PASS** | Action logging, reason codes, rate limit 50/h, review queue and kill switch test 20 days ago |
| CCM-16 | C-15 | Third-party risk | Tier 1 vendors hold a current SOC 2 Type II or ISO 27001 report | `vendors.json` | **FAIL** | VeriDoc India: attestation expired on 2026-10-17 |
| CCM-17 | C-16 | Third-party risk | Tier 1 sub-processors have a breach-notice cascade clause of 24 hours or less | `vendors.json` | **FAIL** | SingCloud Auth Pte. Ltd.: no breach-notification cascade clause, no breach notice time |
| CCM-18 | C-17 | Third-party risk | No unapproved AI tools are in use with company data | `vendors.json` | **FAIL** | Shadow AI in use: NoteFlow AI |
| CCM-19 | C-18 | Network | No admin or database port open to 0.0.0.0/0; GuardDuty and WAF in all regions | `aws_network.json` | **PASS** | No public admin/DB ports; GuardDuty and WAF enabled in all 3 regions |
| CCM-20 | C-19 | Vulnerability management | Critical fixes within 14 days and high fixes within 30 days | `patching_malware.json` | **PASS** | 0 critical findings past SLA; 4 open high within 30-day window |
| CCM-21 | C-20 | Endpoint security | EDR/Defender coverage is 100% on servers and laptops | `patching_malware.json` | **PASS** | 100% coverage on 232 endpoints and servers; last scan 6 days ago |
| CCM-22 | C-21 | Logging and monitoring | Org CloudTrail in all regions, immutable archive and enabled alert rules | `logging_backup.json` | **PASS** | Org trail in 3 regions, validation on, object lock on, 5 alert rules enabled |
| CCM-23 | C-22 | Resilience | PITR, vault lock in all regions and restore test within 90 days | `logging_backup.json` | **FAIL** | arkapay-ledger-eu (eu-central-1) backup vault has no vault lock; last restore test was 150 days ago on 2026-07-20 (SLA 90 days, scope: arkapay-ledger-in only) |

## 3. Control status

| Control | Name | Domain | Type | Status | Checks | Failing checks | Owner |
|---|---|---|---|---|---|---|---|
| C-01 | Administrative account controls | Identity and access | automated | **FAIL** | CCM-01 | CCM-01 | Rohan Kulkarni (CISO) |
| C-02 | MFA on all workforce and contractor accounts | Identity and access | automated | **FAIL** | CCM-02 | CCM-02 | Rohan Kulkarni (CISO) |
| C-03 | Contractor and leaver access revocation within 24 hours | Identity and access | automated | **FAIL** | CCM-03 | CCM-03 | Neha Verma (Head of People & Corporate IT) |
| C-04 | Dormant account review | Identity and access | automated | **PASS** | CCM-04 | - | Neha Verma (Head of People & Corporate IT) |
| C-05 | Secure SDLC: branch protection, signed commits, secret scanning | Change management | automated | **PASS** | CCM-05, CCM-06 | - | Karthik Subramanian (Principal DevOps / Cloud Lead) |
| C-06 | Encryption at rest with KMS customer-managed keys | Data protection | automated | **FAIL** | CCM-07 | CCM-07 | Karthik Subramanian (Principal DevOps / Cloud Lead) |
| C-07 | KYC image export and storage controls | Data protection | automated | **FAIL** | CCM-08 | CCM-08 | Dr. Siddharth Menon (Head of AI/ML) |
| C-08 | Data residency and cross-border transfer mapping | Data protection | automated | **FAIL** | CCM-09 | CCM-09 | Vikram Desai (General Counsel & Global DPO) |
| C-09 | Consent capture, interoperable log and automated erasure | Privacy | automated | **FAIL** | CCM-10 | CCM-10 | Vikram Desai (General Counsel & Global DPO) |
| C-10 | NRIC numbers removed from authentication and lookup | Privacy | automated | **FAIL** | CCM-11 | CCM-11 | Priya Sharma (VP Product), Marcus Tan (VP APAC) |
| C-11 | Human oversight of automated account and payout decisions | AI governance | automated | **FAIL** | CCM-12 | CCM-12 | Dr. Siddharth Menon (Head of AI/ML) |
| C-12 | AI system documentation and impact assessment | AI governance | automated | **FAIL** | CCM-13 | CCM-13 | Dr. Siddharth Menon (Head of AI/ML) |
| C-13 | AI drift, bias and accuracy monitoring | AI governance | automated | **FAIL** | CCM-14 | CCM-14 | Dr. Siddharth Menon (Head of AI/ML) |
| C-14 | Agentic action guardrails and tamper-evident logging | AI governance | automated | **PASS** | CCM-15 | - | Dr. Siddharth Menon (Head of AI/ML) |
| C-15 | Vendor security attestation currency | Third-party risk | automated | **FAIL** | CCM-16 | CCM-16 | Rohan Kulkarni (CISO) |
| C-16 | Vendor contracts: DPA, breach-notice cascade and data intermediary terms | Third-party risk | automated | **FAIL** | CCM-17 | CCM-17 | Vikram Desai (General Counsel & Global DPO) |
| C-17 | Approved AI tool register and shadow AI detection | Third-party risk | automated | **FAIL** | CCM-18 | CCM-18 | Rohan Kulkarni (CISO) |
| C-18 | Network perimeter defence and segmentation | Network | automated | **PASS** | CCM-19 | - | Karthik Subramanian (Principal DevOps / Cloud Lead) |
| C-19 | Security patching within risk-based SLA | Vulnerability management | automated | **PASS** | CCM-20 | - | Rohan Kulkarni (CISO) |
| C-20 | Malware protection on servers and endpoints | Endpoint security | automated | **PASS** | CCM-21 | - | Neha Verma (Head of People & Corporate IT) |
| C-21 | Immutable audit logging and alerting | Logging and monitoring | automated | **PASS** | CCM-22 | - | Rohan Kulkarni (CISO) |
| C-22 | Backup, immutable recovery and restore testing | Resilience | automated | **FAIL** | CCM-23 | CCM-23 | Karthik Subramanian (Principal DevOps / Cloud Lead) |
| C-23 | Annual penetration test and assurance reporting | Assurance | manual | **MANUAL** | - | - | Rohan Kulkarni (CISO) |
| C-24 | Risk governance and quarterly register review | Governance | manual | **MANUAL** | - | - | Ananya Rao (CEO), Rohan Kulkarni (CISO) |
| C-25 | PCI DSS v4.0 scope and cardholder data protection | Compliance | manual | **MANUAL** | - | - | Rohan Kulkarni (CISO) |
| C-26 | Security awareness and phishing training for staff and contractors | People | manual | **MANUAL** | - | - | Neha Verma (Head of People & Corporate IT) |
| C-27 | Written secure configuration standards per system | Configuration | manual | **MANUAL** | - | - | Karthik Subramanian (Principal DevOps / Cloud Lead) |

## 4. Risk register roll-up

Planned residual is the rating when mapped controls work as designed. Effective residual adds +1 to likelihood when a mapped CCM check fails, and +1 to impact when 2 or more mapped controls fail (capped at inherent).

| Risk | Title | Product | Regions | Inherent | Planned residual | Effective residual | Failing controls | Owner |
|---|---|---|---|---|---|---|---|---|
| RISK-001 | Legacy Singapore portals still authenticate users with NRIC numbers | ArkaKYC | SG | Critical (20) | Medium (8) | **High (12)** | C-10, C-02 | Priya Sharma (VP Product), Marcus Tan (VP APAC) |
| RISK-002 | Production KYC images exported to an unapproved, unencrypted S3 bucket | ArkaKYC | IN, SG, EU | Critical (20) | High (10) | **High (15)** | C-07, C-06, C-22 | Dr. Siddharth Menon (Head of AI/ML) |
| RISK-003 | Delayed revocation of access for 25 external contractors | Shared platform | IN, SG, EU | High (12) | Medium (6) | **High (12)** | C-03, C-02 | Neha Verma (Head of People & Corporate IT) |
| RISK-004 | Agentic auto-freeze actions lack a documented human-override SLA | ArkaShield AI | IN, SG, EU | High (12) | Medium (6) | **High (12)** | C-11, C-13 | Dr. Siddharth Menon (Head of AI/ML) |
| RISK-005 | Unencrypted staging S3 buckets expose copied production data | Shared platform | SG, EU | High (12) | Low (4) | **Medium (8)** | C-06, C-07 | Karthik Subramanian (Principal DevOps / Cloud Lead) |
| RISK-006 | KYC OCR sub-processor operates with an expired SOC 2 report | ArkaKYC | IN | High (12) | Low (4) | **Medium (8)** | C-15, C-16, C-17 | Rohan Kulkarni (CISO) |
| RISK-007 | Singapore KYC sub-processor contract lacks a 3-day breach notification cascade | ArkaKYC | SG | High (15) | Medium (5) | **High (10)** | C-16, C-15 | Vikram Desai (General Counsel & Global DPO) |
| RISK-008 | Shadow AI transcription tool used by sales in India and Singapore | Shared platform | IN, SG | High (12) | Medium (6) | **Medium (9)** | C-17, C-16 | Rohan Kulkarni (CISO), Marcus Tan (VP APAC) |
| RISK-009 | DPDP consent log and erasure workflow fail Indian bank reviews | ArkaKYC | IN | Critical (20) | High (10) | **High (15)** | C-09, C-06, C-08 | Vikram Desai (General Counsel & Global DPO) |
| RISK-010 | EU personal payout documents stored in Mumbai without a transfer mechanism | ArkaCheckout | EU | High (10) | Medium (5) | **High (10)** | C-08, C-07, C-16 | Lukas Tamm (VP EMEA), Vikram Desai (Global DPO) |
| RISK-011 | MAS TRM assurance evidence gaps block the Singapore bank deal | Shared platform | SG, IN, EU | Critical (16) | Medium (8) | **High (12)** | C-22 | Rohan Kulkarni (CISO), Marcus Tan (VP APAC) |
| RISK-012 | Shared admin accounts and two contractor accounts without MFA | Shared platform | IN, SG, EU | High (15) | Medium (5) | **High (10)** | C-01, C-02 | Rohan Kulkarni (CISO), Neha Verma (Head of People & IT) |
| RISK-013 | Critical vulnerability exploited on an internet-facing service | ArkaCheckout | IN, SG, EU | High (12) | Low (4) | **Low (4)** | - | Rohan Kulkarni (CISO) |
| RISK-014 | Fraud model drift and false-positive bias harm merchants | ArkaShield AI | SG, IN | High (12) | Low (4) | **Medium (8)** | C-13, C-11 | Dr. Siddharth Menon (Head of AI/ML) |
| RISK-015 | Missing AI impact assessment and model card block EU sales | ArkaShield AI | EU | High (12) | Low (4) | **Medium (8)** | C-12, C-13, C-11 | Dr. Siddharth Menon (Head of AI/ML), Lukas Tamm (VP EMEA) |
| RISK-016 | Cardholder metadata leaks into ArkaCheckout logs and analytics | ArkaCheckout | IN, SG, EU | High (10) | Medium (5) | **High (10)** | C-06 | Rohan Kulkarni (CISO), Meera Nair (VP Engineering) |
| RISK-017 | Secret committed to a GitHub repository reaches production | Shared platform | IN, SG, EU | High (12) | Low (4) | **Medium (8)** | C-01 | Karthik Subramanian (Principal DevOps / Cloud Lead) |
| RISK-018 | Audit logs can be altered or deleted, hiding fraud and admin abuse | Shared platform | IN, SG, EU | High (10) | Medium (5) | **High (10)** | C-22, C-15 | Rohan Kulkarni (CISO) |

### Risks whose effective residual is higher than planned

| Risk | Planned | Effective | Why | Treatment | Due |
|---|---|---|---|---|
| RISK-001 Legacy Singapore portals still authenticate users with NRIC numbers | Medium (8) | High (12) | Controls failing: C-10, C-02 | Mitigate - ship alternative merchant identifiers and disable NRIC lookup in the 14 portals before the deadline | 2026-12-31 |
| RISK-002 Production KYC images exported to an unapproved, unencrypted S3 bucket | High (10) | High (15) | Controls failing: C-07, C-06, C-22 | Mitigate - delete the bucket, move training work to the approved vault with tokenised data and object lock | 2027-01-15 |
| RISK-003 Delayed revocation of access for 25 external contractors | Medium (6) | High (12) | Controls failing: C-03, C-02 | Mitigate - automated HR-to-Okta and GitHub deprovisioning, daily exception report | 2027-02-01 |
| RISK-004 Agentic auto-freeze actions lack a documented human-override SLA | Medium (6) | High (12) | Controls failing: C-11, C-13 | Mitigate - publish override SLA, staff the override queue, track SLA breach rate | 2027-01-31 |
| RISK-005 Unencrypted staging S3 buckets expose copied production data | Low (4) | Medium (8) | Controls failing: C-06, C-07 | Mitigate - enforce SSE-KMS and public access block with Terraform and AWS Config | 2027-01-10 |
| RISK-006 KYC OCR sub-processor operates with an expired SOC 2 report | Low (4) | Medium (8) | Controls failing: C-15, C-16, C-17 | Mitigate - obtain renewal report or reduce data scope, add step-in audit right | 2027-01-20 |
| RISK-007 Singapore KYC sub-processor contract lacks a 3-day breach notification cascade | Medium (5) | High (10) | Controls failing: C-16, C-15 | Mitigate - legal addendum with 24-hour notice to ArkaPay and audit rights | 2027-01-31 |
| RISK-008 Shadow AI transcription tool used by sales in India and Singapore | Medium (6) | Medium (9) | Controls failing: C-17, C-16 | Mitigate - block OAuth app, delete data, provide an approved transcription tool | 2027-01-10 |
| RISK-009 DPDP consent log and erasure workflow fail Indian bank reviews | High (10) | High (15) | Controls failing: C-09, C-06, C-08 | Mitigate - interoperable consent export API and automated erasure job covering backups | 2027-02-15 |
| RISK-010 EU personal payout documents stored in Mumbai without a transfer mechanism | Medium (5) | High (10) | Controls failing: C-08, C-07, C-16 | Mitigate - move bucket to eu-central-1 or complete TIA and update records | 2027-01-31 |
| RISK-011 MAS TRM assurance evidence gaps block the Singapore bank deal | Medium (8) | High (12) | Controls failing: C-22 | Mitigate - enable vault lock in all regions, run a restore test, book the pen test | 2027-01-15 |
| RISK-012 Shared admin accounts and two contractor accounts without MFA | Medium (5) | High (10) | Controls failing: C-01, C-02 | Mitigate - remove shared admins, enforce MFA with Okta policy, break-glass vault for emergency access | 2027-01-05 |
| RISK-014 Fraud model drift and false-positive bias harm merchants | Low (4) | Medium (8) | Controls failing: C-13, C-11 | Mitigate - monthly drift and fairness tests per region, alert on gap above 2 percentage points | 2027-01-20 |
| RISK-015 Missing AI impact assessment and model card block EU sales | Low (4) | Medium (8) | Controls failing: C-12, C-13, C-11 | Mitigate - complete impact assessment and model card before EU release gate | 2027-01-31 |
| RISK-016 Cardholder metadata leaks into ArkaCheckout logs and analytics | Medium (5) | High (10) | Controls failing: C-06 | Mitigate - central log redaction, Snowflake masking policy, quarterly scope review | 2027-02-28 |
| RISK-017 Secret committed to a GitHub repository reaches production | Low (4) | Medium (8) | Controls failing: C-01 | Mitigate - org-wide push protection, pre-commit hooks, short-lived OIDC deploy roles | 2027-02-15 |
| RISK-018 Audit logs can be altered or deleted, hiding fraud and admin abuse | Medium (5) | High (10) | Controls failing: C-22, C-15 | Mitigate - enable S3 object lock in compliance mode and replicate the archive to a separate account | 2027-01-10 |

## 5. Framework mapping coverage

| Framework | Controls mapped | Controls |
|---|---|---|
| CIS Critical Security Controls v8 | 18 | C-01 (5.4, 6.8), C-02 (6.5), C-03 (5.1, 5.3), C-04 (5.2), C-05 (2.1, 16.11), C-06 (3.11), C-07 (3.12), C-10 (6.5), C-15 (15.1), C-17 (2.1, 15.1), C-18 (12.2, 13.4), C-19 (7.4), C-20 (10.1), C-21 (8.2, 8.10), C-22 (11.2, 11.5), C-23 (18.1), C-26 (14.1), C-27 (4.1) |
| India Digital Personal Data Protection Act 2023 | 5 | C-06 (s.8(5) reasonable security safeguards), C-07 (s.8(5)), C-08 (s.16), C-09 (s.6 consent, s.8(7) erasure), C-16 (s.8(6) breach intimation) |
| EU AI Act (Regulation 2024/1689) | 5 | C-11 (Art. 14 human oversight, Art. 26 deployer obligations), C-12 (Art. 9, Art. 11, Art. 13), C-13 (Art. 10 data governance, Art. 15 accuracy and robustness), C-14 (Art. 12 record-keeping, Art. 14), C-17 (Art. 26 deployer obligations) |
| EU GDPR | 5 | C-06 (Art. 32), C-07 (Art. 32), C-08 (Art. 44-49), C-09 (Art. 7, Art. 17), C-16 (Art. 28 processor, Art. 33 breach notification) |
| IMDA AI Verify and Model AI Governance Framework for Agentic AI | 4 | C-11 (Model AI Governance Framework for Agentic AI - human oversight), C-12 (AI Verify - Transparency), C-13 (AI Verify - Robustness, Fairness), C-14 (Model AI Governance Framework for Agentic AI - guardrails and logging) |
| ISO/IEC 27001:2022 Annex A | 23 | C-01 (A.5.15, A.5.18), C-02 (A.5.17), C-03 (A.5.18), C-04 (A.5.18), C-05 (A.8.25, A.8.28), C-06 (A.8.24), C-07 (A.5.34, A.8.12, A.8.24), C-08 (A.5.34), C-09 (A.5.34, A.8.10), C-10 (A.5.17, A.8.26), C-15 (A.5.19, A.5.22), C-16 (A.5.20), C-17 (A.5.19, A.5.23), C-18 (A.8.20, A.8.21), C-19 (A.8.8), C-20 (A.8.7), C-21 (A.8.15, A.8.16), C-22 (A.8.13), C-23 (A.8.29, A.8.34), C-24 (A.5.1, A.5.4), C-25 (A.5.34, A.8.11), C-26 (A.6.3), C-27 (A.8.9) |
| ISO/IEC 42001 AI management system | 4 | C-11 (Operational controls - human oversight), C-12 (AI system impact assessment, AI system documentation), C-13 (Monitoring and measurement), C-14 (Logging and monitoring) |
| MAS Cyber Hygiene Notice (FSM-N06 / Notice 655): 4.1 to 4.6 | 6 | C-01 (4.1 Administrative accounts), C-02 (4.6 Multi-factor authentication), C-18 (4.4 Network perimeter defence), C-19 (4.2 Security patches), C-20 (4.5 Malware protection), C-27 (4.3 Security standards) |
| MAS Technology Risk Management Guidelines (Jan 2021) | 13 | C-01 (Access control), C-02 (Access control), C-03 (Access control), C-04 (Access control), C-11 (AI risk management), C-15 (Third-party risk management), C-18 (Network and infrastructure security), C-19 (Security assessment and vulnerability management), C-21 (Cyber operations - logging and monitoring), C-22 (Resilience and recovery testing), C-23 (Security assessment and audit), C-24 (Governance and risk management), C-26 (Cyber security awareness) |
| NIST CSF 2.0 | 27 | C-01 (PR.AA-05), C-02 (PR.AA-03), C-03 (PR.AA-05), C-04 (PR.AA-05), C-05 (PR.PS-01, PR.DS-02), C-06 (PR.DS-01), C-07 (PR.DS-01, PR.DS-10), C-08 (PR.DS-01), C-09 (PR.DS-10), C-10 (PR.AA-03), C-11 (GV.RM-01), C-12 (ID.RA-01, GV.RM-01), C-13 (DE.CM-09), C-14 (DE.CM-01), C-15 (GV.SC-01), C-16 (GV.SC-01), C-17 (ID.AM-01, GV.SC-01), C-18 (PR.IR-01), C-19 (PR.PS-02), C-20 (DE.CM-01), C-21 (DE.CM-01, DE.AE-02), C-22 (RC.RP-01), C-23 (ID.RA-01), C-24 (GV.RM-01), C-25 (PR.DS-01), C-26 (PR.AT-01), C-27 (PR.PS-01) |
| PCI DSS v4.0 | 1 | C-25 (Req 3, 4, 10) |
| Singapore PDPA 2012 | 6 | C-06 (s.24), C-07 (s.24), C-08 (s.26), C-09 (s.13, s.25), C-10 (PDPC NRIC advisory; restriction from 2027-01-01), C-16 (s.24 protection, breach notification and Data Intermediary obligations) |
| SOC 2 Trust Services Criteria | 25 | C-01 (CC6.1, CC6.3), C-02 (CC6.1), C-03 (CC6.2, CC6.3), C-04 (CC6.3), C-05 (CC8.1), C-06 (CC6.1, C1.1), C-07 (C1.1), C-08 (P6.1), C-09 (P4.2, P4.3), C-10 (CC6.1), C-13 (CC7.2), C-14 (CC7.2), C-15 (CC9.2), C-16 (CC9.2, CC7.4, P6.1), C-17 (CC9.2), C-18 (CC6.6), C-19 (CC7.1), C-20 (CC6.8), C-21 (CC7.2, CC7.3), C-22 (A1.2, A1.3), C-23 (CC4.1, CC7.1), C-24 (CC1.2, CC3.2), C-25 (C1.1), C-26 (CC1.4, CC2.2), C-27 (CC7.1) |

Mapping note: these are portfolio mappings. Verify exact clause text against the official standard before an audit.

## 6. Evidence inventory

| Evidence file | Source | Collected at | Method | Checks using it |
|---|---|---|---|---|
| `evidence/snapshots/2026-12-18/arkakyc_portals.json` | ArkaKYC production portal configuration export | 2026-12-18T14:51:48Z | bundled_sample | CCM-11 |
| `evidence/snapshots/2026-12-18/arkakyc_privacy.json` | ArkaKYC consent ledger, DSR erasure pipeline and regional encryption config | 2026-12-18T14:51:48Z | bundled_sample | CCM-10 |
| `evidence/snapshots/2026-12-18/arkashield_ai.json` | ArkaShield AI model registry, agentic policy engine config, ML monitoring export | 2026-12-18T14:51:48Z | bundled_sample | CCM-12, CCM-13, CCM-14, CCM-15 |
| `evidence/snapshots/2026-12-18/aws_network.json` | AWS Config, VPC security group export, GuardDuty and WAF configuration (3 regions) | 2026-12-18T14:51:48Z | bundled_sample | CCM-19 |
| `evidence/snapshots/2026-12-18/aws_storage.json` | AWS Config advanced query and S3 / RDS / KMS inventory across ap-south-1, ap-southeast-1, eu-central-1 | 2026-12-18T14:51:48Z | bundled_sample | CCM-07, CCM-08, CCM-09 |
| `evidence/snapshots/2026-12-18/github_org.json` | GitHub Enterprise Cloud organization API and audit log stream | 2026-12-18T14:51:48Z | bundled_sample | CCM-05, CCM-06 |
| `evidence/snapshots/2026-12-18/logging_backup.json` | CloudTrail organization export, S3 log archive config, AWS Backup, restore test log | 2026-12-18T14:51:48Z | bundled_sample | CCM-22, CCM-23 |
| `evidence/snapshots/2026-12-18/okta_identity.json` | Okta Admin API, HR roster, GitHub org member export | 2026-12-18T14:51:48Z | bundled_sample | CCM-01, CCM-02, CCM-03, CCM-04 |
| `evidence/snapshots/2026-12-18/patching_malware.json` | AWS Inspector, ECR image scan, Jamf, Intune, GuardDuty Malware Protection, EDR console | 2026-12-18T14:51:48Z | bundled_sample | CCM-20, CCM-21 |
| `evidence/snapshots/2026-12-18/vendors.json` | TPRM register, Google Workspace OAuth app inventory, expense system export (synthetic) | 2026-12-18T14:51:48Z | bundled_sample | CCM-16, CCM-17, CCM-18 |

## 7. Limits of this report

- Evidence files are synthetic extracts unless the manifest says they were collected live. They show the method, not a full live cloud account.
- A PASS means the sampled evidence meets the rule on the review date. It is not an audit opinion.
- Manual controls (pen test, risk review, PCI scope, awareness, written standards) have no CCM check and need human evidence.
- The re-rating rule is a simple deterministic model. It is not a FAIR loss model.

