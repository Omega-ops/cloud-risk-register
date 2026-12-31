# ArkaPay GRC: Cloud Risk Register and Control Compliance Mapper

This is a project I built to learn GRC. It takes an imaginary company, ArkaPay
Technologies, and runs a full risk and control cycle on it: a risk register, a
control list, automated checks, and re-scored risks. The evidence is made up on
purpose. It shows the method, not a real cloud account.

I am interested in cybersecurity GRC, and specifically in how risks and controls
connect. I wanted to see it end to end, on a company I could make up myself,
instead of reading about it. So I built ArkaPay, gave it three products in three
regions, and wrote the checks myself. I am also considering branching out more
into law later, namely mergers and acquisitions, and this project is where the
technology side and the legal side meet for me.

## The company behind the data

ArkaPay is a B2B FinTech. It sells payment and risk tools to other businesses.
It runs three products:

- **ArkaCheckout** takes payments and sends payouts.
- **ArkaShield AI** checks each payment for fraud. It can freeze a payout.
- **ArkaKYC** checks the identity of merchants and users.

ArkaPay has staff in Bengaluru, Singapore, and Estonia. Its data sits in three
AWS regions. A region is a group of data centres in one area of the world.

| Short name | AWS region | Home data |
|---|---|---|
| IN | ap-south-1 (Mumbai) | India |
| SG | ap-southeast-1 (Singapore) | ASEAN |
| EU | eu-central-1 (Frankfurt) | EU |

The review date is 17 December 2026. You can read the full company picture,
the assets, and the current pressures in `docs/arkapay_company_profile.txt`.

## What the project does

The project has five parts. Each part feeds the next one.

**1. The risk register.** A risk is something bad that could happen. The
register lists 18 risks across the three products and three regions. Each risk
names a threat (who or what causes harm) and a weakness that lets the harm
happen. Each risk gets two scores. The score multiplies likelihood (how likely
the event is, on a 1 to 5 scale) by impact (how bad it is, on a 1 to 5 scale).
The score gives a band: Low, Medium, High, or Critical. I score every risk
twice:

- **Inherent risk** is the score before any control exists.
- **Planned residual risk** is the score I expect when controls work.

Each risk also has mapped controls, an owner, a treatment plan, and a due date.
The register includes the four seed risks from the company profile
(RISK-001 to RISK-004).

**2. The control list.** A control is a safeguard that lowers a risk. The list
has 27 controls. Each control maps to free frameworks. A framework is a
published set of good practices. The controls map to:

- MAS Cyber Hygiene Notice (FSM-N06, formerly Notice 655), areas 4.1 to 4.6
- MAS Technology Risk Management Guidelines
- ISO/IEC 27001:2022 Annex A and the SOC 2 Trust Services Criteria
- ISO/IEC 42001, the EU AI Act, IMDA AI Verify, and the IMDA Agentic AI framework
- India DPDP Act, GDPR, and Singapore PDPA
- NIST CSF 2.0, CIS Controls v8, and PCI DSS v4.0

**3. The CCM checks.** CCM means continuous controls monitoring. These are
checks that a computer runs again and again, not once a year. The 23 checks in
`ccm.py` read 10 evidence files in `evidence/`. Evidence is proof. Here, each
evidence file is a JSON file. JSON is a plain text format that stores data in
labeled fields. A JSON file looks like an export from Okta, GitHub, AWS, or
the vendor list. Each check sets its control to PASS or FAIL.

**4. Re-scoring the risks.** A risk score is only true if the controls work.
So the tool scores each risk again. When a mapped control fails a check, the
risk goes up:

- Residual likelihood goes up by 1.
- If 2 or more mapped controls fail, residual impact also goes up by 1.
  Impact never goes above the inherent impact.

The report then shows where the planned score was too low.

**5. The reports.** The script writes a Markdown report, three CSV files, and
an Excel workbook. Markdown is a plain text format that reads well on GitHub.
CSV is a simple table file that any spreadsheet can open.

## What is in each file

```
docs/arkapay_company_profile.txt   The company, products, regions, zones, assets, and pressures
data/risk_register.json           18 risks, 4 trust zones, 14 assets, and risk appetite
data/controls.json                 27 controls with framework mappings
evidence/*.json                    10 made-up evidence files (each one names its source)
evidence/snapshots/                Dated collection snapshots and their manifests (built by collect.py)
collect.py                         Evidence collector: gathers evidence and saves a dated snapshot
ccm.py                             23 checks, control status, risk re-scoring, and report writers
reports/                           Output files. Run ccm.py to rebuild them.
README.md                          This file
```

## How to run it

Open a terminal in the project folder. Type:

```bash
python3 ccm.py
```

You need Python 3.8 or newer. The script reads the data and evidence files. It
runs the 23 checks. It writes new files into `reports/`. It also prints a short
table on the screen. The table shows one line for each check: PASS or FAIL, the
check ID, the area, and a short result. At the end it prints the totals. On
the current data it prints 8 PASS and 15 FAIL checks.

You can run it as often as you like. Each run replaces the files in `reports/`.
Your data files do not change.

## Collect fresh evidence (the evidence collector)

The checks read evidence files. `collect.py` is the tool that gathers them. It
adds where each file came from, the mode, and the time to each file. Then it
writes a dated snapshot folder with a `manifest.json`. The manifest lists a
SHA-256 hash for each file. A hash is a short fingerprint. If one byte of the
file changes, the hash changes.

Run the collector on the bundled sample data:

```bash
python3 collect.py
```

This writes 10 evidence files and `manifest.json` into
`evidence/snapshots/<date>/`. Now run the checks on that snapshot:

```bash
python3 ccm.py --evidence evidence/snapshots/<date>
```

The collector has three modes:

| Mode | Where the data comes from | When to use it |
|---|---|---|
| `sample` | The bundled synthetic files in `evidence/` | Practice, demos, no accounts |
| `export` | Provider export JSON files in a folder you name with `--exports-dir` | You exported data from Okta, AWS, or an HR system |
| `live` | The GitHub REST API, for `github_org`, and the AWS CLI, for `aws_storage` and `aws_network` | You want real repo or cloud settings |

To collect GitHub repo settings live:

```bash
GITHUB_TOKEN=... python3 collect.py --github-org your-org
```

The token needs read access to the org and its repo settings. If `GITHUB_TOKEN`
is not set, the collector also tries the token from the `gh` command line tool.
With no token it can read public repos only. The other eight files stay in
sample or export mode.

To collect AWS storage and network settings live (needs the AWS CLI and valid
credentials, for example via `aws configure` or `AWS_PROFILE`):

```bash
python3 collect.py --aws
python3 collect.py --aws --aws-profile arkapay-prod
```

This reads S3 buckets, RDS instances, KMS keys, security groups, GuardDuty,
and WAF across the three ArkaPay regions. Tags on buckets and security groups
(`Environment`, `Owner`, `HoldsKycImages`, `ApprovedKycExportTarget`,
`DeclaredResidency`, `HoldsEuPersonalData`, `Purpose`) drive the checks; buckets
and groups without tags get safe defaults. If the AWS CLI is missing or a call
fails, those two files fall back to sample or export mode. The other eight
files stay in sample or export mode.

### Minimum IAM permissions for `--aws`

The adapter only reads. It never writes. Grant these read-only actions to the
IAM user or role whose credentials the AWS CLI uses (for example via
`aws configure` or `AWS_PROFILE`):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "StorageRead",
      "Effect": "Allow",
      "Action": [
        "s3:ListAllMyBuckets",
        "s3:GetBucketLocation",
        "s3:GetEncryptionConfiguration",
        "s3:GetPublicAccessBlock",
        "s3:GetObjectLockConfiguration",
        "s3:GetBucketTagging",
        "rds:DescribeDBInstances",
        "kms:ListKeys",
        "kms:ListAliases",
        "kms:GetKeyRotationStatus",
        "kms:DescribeKey"
      ],
      "Resource": "*"
    },
    {
      "Sid": "NetworkRead",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeFlowLogs",
        "guardduty:ListDetectors",
        "wafv2:ListWebACLs"
      ],
      "Resource": "*"
    }
  ]
}
```

Notes:

- `s3:ListAllMyBuckets` is account-wide. The other S3 actions are per bucket.
- RDS, KMS, EC2, GuardDuty and WAF actions are region-scoped. Run the adapter
  in each region you want, or grant them for `*`.
- `kms:ListKeys` and `kms:ListAliases` are needed to enumerate keys; the rest
  describe each key.
- If a permission is missing, that part of the collection prints a warning and
  the whole file falls back to sample or export mode.

Limits of the collector:

- Live GitHub reads only what the token can see. If the API refuses a call, the
  setting counts as not enabled, and the collector prints a warning and stores
  it in the manifest.
- Live AWS reads only what the credentials can see. A missing AWS CLI, a missing
  permission, or a failed call makes that file fall back to sample or export
  mode, with a warning in the manifest. Tags drive the checks; buckets and
  groups without tags get safe defaults, so the result may differ from a
  hand-curated export.
- AWS, Okta, and the other providers have no live API adapter here beyond what
  is listed above. Use export mode for them.
- A hash proves the snapshot file did not change after collection. It does not
  prove the source system was correct.

## What the checks test

| Area | Checks | Evidence file | What it tests |
|---|---|---|---|
| Identity and access | CCM-01 to CCM-04 | `okta_identity.json` | Shared admin accounts, missing MFA, late removal of contractor access, unused accounts |
| Change management | CCM-05, CCM-06 | `github_org.json` | Branch protection, signed commits, secret scanning, and push protection on 48 repos |
| Data protection | CCM-07 to CCM-09 | `aws_storage.json` | Encryption and public access, KYC export targets, and data staying in its region |
| Privacy | CCM-10, CCM-11 | `arkakyc_privacy.json`, `arkakyc_portals.json` | Consent export, automated erasure, and the NRIC login ban |
| AI governance | CCM-12 to CCM-15 | `arkashield_ai.json` | Human-override time limit, model cards, impact assessments, drift and bias tests, and action guardrails |
| Third-party risk | CCM-16 to CCM-18 | `vendors.json` | Current SOC 2 or ISO 27001 reports, a 3-day breach notice clause, and shadow AI (NoteFlow) |
| Network and patching | CCM-19, CCM-20 | `aws_network.json`, `patching_malware.json` | Public admin ports, GuardDuty and WAF, patch time limits, and image scans |
| Endpoint security | CCM-21 | `patching_malware.json` | Malware protection on servers and laptops, and scan age |
| Logging and backup | CCM-22, CCM-23 | `logging_backup.json` | CloudTrail in all regions, a locked log archive, point-in-time recovery, backup locks, and a restore test within 90 days |

A few words used above:

- **MFA** means multi-factor authentication. A user signs in with a password
  and a second proof, like a code on a phone.
- **NRIC** is the national ID number in Singapore.
- **Shadow AI** is an AI tool that staff use without approval.
- **Point-in-time recovery** lets you restore a database to a chosen moment.
- **Object lock** stops anyone from deleting an object in a storage bucket.

## What the latest run showed

The run on 17 December 2026 gave this result:

- **Checks:** 23 total. 8 passed and 15 failed.
- **Controls:** 22 automated controls. 7 passed and 15 failed.
  The other 5 controls are manual. A person must check them.
- **Risks:** 18 total. After re-scoring, 0 are Critical, 11 are High,
  6 are Medium, and 1 is Low.
- **Effect of failed checks:** 17 of the 18 risks moved up from their planned
  score. Only RISK-013 stayed at Low.

The failed checks match the story in the company profile:

- 14 Singapore portals still use NRIC numbers to log users in.
- A data science bucket holds KYC images with no encryption and no approval.
- Two staging buckets have no encryption. This repeats a past audit finding.
- Two of four sampled contractor exits took over 24 hours to remove access.
- ArkaShield AI can freeze a payout, but it has no written time limit for a
  person to reverse the freeze.
- One production AI model has no model card and no impact assessment.
- The Singapore fraud model has not had a drift or bias test for 120 days.
- VeriDoc India has an expired SOC 2 report.
- SingCloud has no breach notice clause in its contract.
- Sales staff use NoteFlow AI without approval.
- One backup region has no vault lock, and the last restore test was 150 days ago.

## How to read the main report

Open `reports/ccm_report.md`. Read the sections in this order:

1. **Scope, boundaries, and assets.** This shows the four trust zones, the
   14 assets, and the risk appetite. Start here for context.
2. **Executive summary.** This shows four numbers: checks passed, controls
   passed, manual controls, and how many risks moved up.
3. **Failing checks and required action.** This is your fix list. Each row
   names the failed check, the control, and the reason in one line.
4. **CCM check results.** This shows all 23 checks. Each row points to the
   evidence file that the check read.
5. **Control status.** This shows all 27 controls. Each one is PASS, FAIL, or
   MANUAL. MANUAL means a person must check it.
6. **Risk register roll-up.** This shows each risk with three scores:
   inherent, planned residual, and new residual. Look at the third score.
   It uses the failed checks in the maths.
7. **Risks whose effective residual is higher than planned.** This is the
   short list for managers. It shows why each risk moved up, the fix plan,
   and the due date.
8. **Framework mapping coverage.** This shows how many controls map to each
   framework.
9. **Limits.** Read this before you quote any number in an interview.

## A risk row as a story

Look at RISK-001 in the risk table.

- **Title:** Legacy Singapore portals still log users in with NRIC numbers.
- **Inherent:** Critical. The score is 5 times 4, which is 20, before controls.
- **Planned residual:** Medium. The score is 2 times 4, which is 8, if controls work.
- **New residual:** High. The score is 3 times 5, which is 15.
- **Failing controls:** C-10 and C-02.

Here is the story in plain words. Two controls should hold this risk down.
Both are failing. Check CCM-11 says 14 portals still use NRIC. Check CCM-02
says two contractor accounts have no MFA. The rule says two failed controls
add 1 to likelihood and 1 to impact. So the risk is not Medium. It is High.

This is the point of the project. A plain spreadsheet would still say Medium.
The live check results correct it.

## Open the Excel workbook

Open `reports/arkapay_grc_workbook.xlsx`. It has seven sheets:

| Sheet | Use it for |
|---|---|
| Summary | A one-page status for a manager |
| Scope | Trust boundaries, products, assets, regions, and risk appetite |
| Risks | The full register with all scores and owners. Filter "Effective Residual Band" to find High risks |
| Controls | Each control with its owner, checks, and framework references |
| CCM Checks | Each check with its result and the exact findings |
| Framework Map | Which controls map to MAS, ISO, SOC 2, GDPR, and the other frameworks |
| Evidence | Where each evidence file came from and which checks use it |

The top row is frozen. You can sort and filter without losing the header.

## Try it yourself: change one fact

This is the best way to see how the parts connect. Copy the evidence file
first, so you can undo your change.

1. Open `evidence/logging_backup.json`.
2. Find the backup entry named `arkapay-ledger-eu`. Change `"vault_lock": false`
   to `"vault_lock": true`.
3. Find `last_restore_test`. Change `"date": "2026-07-20"` to a recent date,
   like `"2026-12-01"`. Change `"days_ago": 150` to `"days_ago": 16`.
4. Save the file.
5. Run `python3 ccm.py` again.

Now check CCM-23 passes. Control C-22 passes. RISK-011 drops from High (12)
to its planned Medium (8), because none of its mapped controls fail any more.
Risk RISK-018 keeps the same High score for now, because another mapped
control still fails. Every number updates by itself. You did not touch the
code.

Keep the JSON valid when you edit. JSON needs double quotes around text and
needs a comma between items. One missing comma stops the script. The error
message shows the line number that needs a look.

## Add your own risk

Open `data/risk_register.json`. Copy one risk block as a template. Paste it at
the end of the risks list. Then change these fields:

- `id`: use the next number, like `RISK-019`.
- `title`, `threat`, `vulnerability`: write them in plain words.
- `product` and `regions`: pick from the lists at the top of the file.
- `assets`: use asset IDs, like `A8`.
- `likelihood` and `impact`: whole numbers from 1 to 5.
- `controls`: a list of control IDs, like `["C-06", "C-22"]`.
- `residual_likelihood` and `residual_impact`: the score you expect when
  controls work.
- `owner`, `treatment`, `due_date`, `status`: who owns the risk, the fix plan,
  the deadline, and where it stands.

Save the file and run `python3 ccm.py`. The new risk appears in every report.
The code scores it again using the controls you mapped.

Add a comma after the closing brace of the risk above. Do not add a comma
after the last risk. This is the most common mistake.

## Change the review date

Open `ccm.py`. Find this line near the top:

```python
AS_OF = date(2026, 12, 17)
```

Change the date to the day you want. The vendor report expiry checks and the
report date use it. Then run the tool again.

## Use this project in an interview

Bring the workbook and the Markdown report. Tell the story in this order:

1. The company: a FinTech with three products in three regions.
2. The register: 18 risks, each scored twice on a 5 by 5 grid.
3. The controls: 27 controls mapped to free frameworks like MAS Cyber Hygiene
   and ISO 27001.
4. The checks: 23 automated checks that read evidence and set each control to
   PASS or FAIL.
5. The main idea: when a control fails, the risk score goes up. On this data,
   17 of 18 risks look worse than planned.
6. The next step: a named fix for each failed check, with an owner and a date.

Then say clearly that the evidence is made up. Say also that a PASS is not an
audit opinion. Being honest about limits makes your work stronger, not weaker.

## Write your own evidence

You can use the same checks on a real or practice environment. Put real export
files in a folder and run `collect.py --exports-dir <folder>`, keeping the same
field names. Or replace one file in `evidence/` and run `ccm.py`. The checks do
not need to change. GitHub repo settings can be collected live with
`collect.py --github-org <org>`. AWS storage and network settings can be
collected live with `collect.py --aws`.

Start with `okta_identity.json`, `github_org.json`, and `aws_storage.json`.
These match the controls that managers ask about most.

## What not to do

- Do not edit files in `reports/`. Each run rebuilds them.
- Do not change a risk score just to make the report look better. Fix the
  evidence or the control instead.
- Do not delete an evidence file. A missing file stops the tool.
- Do not present a PASS as proof of compliance in a real audit. It only means
  the sample met the rule on that date.

## What each output file gives you

| File | Content |
|---|---|
| `reports/ccm_report.md` | The full report: summary, failed checks, control status, risk scores, framework coverage, and evidence list |
| `reports/arkapay_grc_workbook.xlsx` | An Excel workbook with 7 sheets: Summary, Scope, Risks, Controls, CCM Checks, Framework Map, and Evidence |
| `reports/csv/risk_register_rated.csv` | Each risk with inherent, planned, and new residual scores |
| `reports/csv/control_status.csv` | Each control marked PASS, FAIL, or MANUAL |
| `reports/csv/ccm_checks.csv` | Each check with its evidence file and result |

## Limits

- The bundled evidence is made up. It shows how the method works, not the state
  of a real cloud account. A snapshot collected live from GitHub shows only
  what the API token could read. A snapshot collected live from AWS shows only
  what the credentials could read.
- A PASS means the sampled evidence met the rule on that date. It is not an
  audit opinion.
- The re-scoring rule is simple and always gives the same result. It is not
  a full financial loss model, such as FAIR.

## Free resources used for the mappings

- MAS notices and TRM Guidelines: mas.gov.sg (FSM-N06 Cyber Hygiene)
- IMDA AI Verify and the Model AI Governance Framework for Agentic AI: imda.gov.sg
- EU AI Act: eur-lex.europa.eu
- India DPDP Act 2023: meity.gov.in
- Singapore PDPC NRIC advisory and breach notice rules: pdpc.gov.sg
- ISO/IEC 27001:2022 Annex A list and SOC 2 criteria: public summaries
- NIST CSF 2.0: nist.gov
- CIS Controls v8: cisecurity.org
- PCI DSS v4.0: pcisecuritystandards.org
