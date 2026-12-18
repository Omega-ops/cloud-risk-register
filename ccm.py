#!/usr/bin/env python3
"""
ArkaPay GRC - Cloud Risk Register & Control Compliance Mapper (CCM)
===================================================================
Standard library only. Run:  python3 ccm.py

What it does:
1. Loads the risk register (data/risk_register.json) and control catalog (data/controls.json).
2. Runs 23 continuous control checks against synthetic evidence exports in evidence/.
3. Sets each automated control to PASS or FAIL from its checks.
4. Re-rates residual risk when a mapped control fails (likelihood +1; impact +1 if 2+ controls fail).
5. Writes: console summary, reports/ccm_report.md, CSV exports and an Excel workbook (.xlsx).
"""
import argparse
import csv
import html
import json
import re
import sys
import zipfile
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
EVIDENCE = ROOT / "evidence"
REPORTS = ROOT / "reports"

AS_OF = date(2026, 12, 17)
REQUIRED_REGIONS = ["ap-south-1", "ap-southeast-1", "eu-central-1"]
ADMIN_PORTS = {22, 3389, 3306, 5432, 6379, 9200, 27017}

CHECKS = []


def check(cid, control, area, title, evidence):
    def deco(fn):
        CHECKS.append({"id": cid, "control": control, "area": area, "title": title,
                       "evidence": evidence, "fn": fn})
        return fn
    return deco


def band(score):
    if score >= 16:
        return "Critical"
    if score >= 10:
        return "High"
    if score >= 5:
        return "Medium"
    return "Low"


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def load_evidence(evidence_dir=None):
    evidence_dir = Path(evidence_dir) if evidence_dir else EVIDENCE
    ev = {}
    for path in sorted(evidence_dir.glob("*.json")):
        if path.name == "manifest.json":
            continue
        ev[path.stem] = load_json(path)
    return ev


# ---------------------------------------------------------------------------
# Checks: identity and access
# ---------------------------------------------------------------------------
@check("CCM-01", "C-01", "Identity and access", "No shared admin accounts; admin count within limit", "okta_identity")
def ccm_01(ev, as_of):
    data = ev["okta_identity"]
    admins = data["admin_accounts"]
    shared = [a for a in admins if a.get("type") != "human_named"]
    findings = []
    if shared:
        findings.append("%d shared or generic admin accounts: %s" % (
            len(shared), ", ".join(a["account"] for a in shared)))
    if len(admins) > 8:
        findings.append("%d admin accounts exceeds the limit of 8" % len(admins))
    ok = not findings
    summary = ("%d admin accounts, all named and within limit" % len(admins)) if ok else "; ".join(findings)
    return {"passed": ok, "summary": summary, "findings": findings}


@check("CCM-02", "C-02", "Identity and access", "MFA enrolled for every active account", "okta_identity")
def ccm_02(ev, as_of):
    users = ev["okta_identity"]["users"]
    active = [u for u in users if u.get("status") == "active"]
    missing = [u for u in active if not u.get("mfa_enrolled")]
    findings = ["MFA not enrolled: %s (%s, %s)" % (u["name"], u["email"], u["type"]) for u in missing]
    ok = not findings
    summary = ("All %d sampled active accounts have MFA" % len(active)) if ok else \
        "%d active accounts have no MFA: %s" % (len(missing), ", ".join(u["email"] for u in missing))
    if not ok and "summary" in ev["okta_identity"]:
        s = ev["okta_identity"]["summary"]
        summary += " (%d of %d active accounts in the full population)" % (
            s["users_without_mfa"], s["active_accounts"])
    return {"passed": ok, "summary": summary, "findings": findings}


@check("CCM-03", "C-03", "Identity and access", "Contractor access revoked within 24 hours of end date", "okta_identity")
def ccm_03(ev, as_of):
    rows = ev["okta_identity"]["terminated_contractors"]
    late = [r for r in rows if max(r["okta_revoked_hours"], r["github_removed_hours"]) > 24]
    findings = ["%s (ended %s): Okta %dh, GitHub %dh" % (
        r["name"], r["end_date"], r["okta_revoked_hours"], r["github_removed_hours"]) for r in late]
    ok = not findings
    summary = ("All %d sampled contractor exits revoked within 24h" % len(rows)) if ok else \
        "%d of %d sampled contractor exits took longer than 24h" % (len(late), len(rows))
    return {"passed": ok, "summary": summary, "findings": findings}


@check("CCM-04", "C-04", "Identity and access", "No active account dormant for more than 90 days", "okta_identity")
def ccm_04(ev, as_of):
    users = ev["okta_identity"]["users"]
    dormant = [u for u in users if u.get("status") == "active" and u.get("last_login_days_ago", 0) > 90]
    findings = ["%s (%s): %d days since last sign-in" % (u["name"], u["email"], u["last_login_days_ago"]) for u in dormant]
    ok = not findings
    max_days = max((u.get("last_login_days_ago", 0) for u in users), default=0)
    summary = ("No dormant accounts; oldest sign-in is %d days" % max_days) if ok else \
        "%d dormant accounts over 90 days" % len(dormant)
    return {"passed": ok, "summary": summary, "findings": findings}


@check("CCM-05", "C-05", "Change management", "All repositories protect the default branch and scan secrets", "github_org")
def ccm_05(ev, as_of):
    g = ev["github_org"]
    s = g["summary"]
    total = g["total_repos"]
    gaps = []
    if s["repos_with_branch_protection"] < total:
        gaps.append("branch protection on %d/%d repos" % (s["repos_with_branch_protection"], total))
    if s["repos_requiring_signed_commits"] < total:
        gaps.append("signed commits on %d/%d repos" % (s["repos_requiring_signed_commits"], total))
    if s["repos_with_secret_scanning"] < total:
        gaps.append("secret scanning on %d/%d repos" % (s["repos_with_secret_scanning"], total))
    if s["repos_with_push_protection"] < total:
        gaps.append("push protection on %d/%d repos" % (s["repos_with_push_protection"], total))
    ok = not gaps
    summary = ("%d/%d repos have branch protection, signed commits, secret scanning and push protection" % (total, total)) if ok else "; ".join(gaps)
    return {"passed": ok, "summary": summary, "findings": gaps}


@check("CCM-06", "C-05", "Change management", "No open secret-scanning or critical code-scanning alerts", "github_org")
def ccm_06(ev, as_of):
    g = ev["github_org"]
    s = g["summary"]
    findings = []
    if s["open_secret_scanning_alerts"] > 0:
        findings.append("%d open secret-scanning alerts" % s["open_secret_scanning_alerts"])
    for alert in g.get("open_secret_alerts", []):
        findings.append("secret alert: %s in %s" % (alert.get("type"), alert.get("repo")))
    if s["open_critical_code_scanning_alerts"] > 0:
        findings.append("%d open critical code-scanning alerts" % s["open_critical_code_scanning_alerts"])
    ok = not findings
    summary = "%d open secret alerts, %d open critical code alerts" % (
        s["open_secret_scanning_alerts"], s["open_critical_code_scanning_alerts"]) if ok else "; ".join(findings)
    return {"passed": ok, "summary": summary, "findings": findings}


# ---------------------------------------------------------------------------
# Checks: data protection and privacy
# ---------------------------------------------------------------------------
@check("CCM-07", "C-06", "Data protection", "Production and staging storage is encrypted and not public", "aws_storage")
def ccm_07(ev, as_of):
    data = ev["aws_storage"]
    findings = []
    for b in data["s3_buckets"]:
        if b["environment"] in ("prod", "staging"):
            if b.get("encryption") in (None, "", "none"):
                findings.append("bucket %s (%s, %s) has encryption=%s" % (b["name"], b["region"], b["environment"], b.get("encryption")))
            if not b.get("public_access_block"):
                findings.append("bucket %s has no public access block" % b["name"])
    for db in data["rds_instances"]:
        if db["environment"] == "prod" and not db.get("encrypted"):
            findings.append("RDS %s (%s) is not encrypted" % (db["name"], db["region"]))
    ok = not findings
    n = len([b for b in data["s3_buckets"] if b["environment"] in ("prod", "staging")]) + len(data["rds_instances"])
    summary = ("All %d prod/staging buckets and RDS instances are encrypted with public access blocked" % n) if ok else "; ".join(findings)
    return {"passed": ok, "summary": summary, "findings": findings}


@check("CCM-08", "C-07", "Data protection", "KYC images only stored or exported to approved encrypted vaults", "aws_storage")
def ccm_08(ev, as_of):
    buckets = [b for b in ev["aws_storage"]["s3_buckets"] if b.get("holds_kyc_images")]
    findings = []
    for b in buckets:
        problems = []
        if not b.get("approved_kyc_export_target"):
            problems.append("not an approved KYC vault")
        if b.get("encryption") in (None, "", "none"):
            problems.append("unencrypted")
        if not b.get("object_lock"):
            problems.append("no object lock")
        if problems:
            findings.append("%s (%s): %s" % (b["name"], b["environment"], ", ".join(problems)))
    ok = not findings
    summary = ("%d KYC buckets are approved, encrypted and locked" % len(buckets)) if ok else "; ".join(findings)
    return {"passed": ok, "summary": summary, "findings": findings}


@check("CCM-09", "C-08", "Data protection", "Personal data stored in the declared region", "aws_storage")
def ccm_09(ev, as_of):
    findings = []
    for b in ev["aws_storage"]["s3_buckets"]:
        if b.get("declared_residency") and b["region"] != b["declared_residency"]:
            findings.append("bucket %s declared %s but located in %s" % (b["name"], b["declared_residency"], b["region"]))
    ok = not findings
    summary = "All residency-tagged buckets match their declared region" if ok else "; ".join(findings)
    return {"passed": ok, "summary": summary, "findings": findings}


@check("CCM-10", "C-09", "Privacy", "Consent export and automated erasure work in all regions", "arkakyc_privacy")
def ccm_10(ev, as_of):
    p = ev["arkakyc_privacy"]
    consent = p["consent"]
    erasure = p["erasure_workflow"]
    findings = []
    if not consent.get("capture_per_purpose"):
        findings.append("consent is not captured per purpose")
    if not consent.get("versioned_notice"):
        findings.append("consent notice is not versioned")
    if not consent.get("interoperable_export"):
        findings.append("consent log is not exportable in an interoperable format (India bank blocker)")
    if consent.get("withdrawal_stops_processing_hours", 999) > 72:
        findings.append("consent withdrawal takes %sh to stop processing" % consent["withdrawal_stops_processing_hours"])
    if not erasure.get("automated"):
        findings.append("erasure is manual (%d tickets last quarter, median %d days)" % (
            erasure.get("manual_tickets_last_quarter", 0), erasure.get("median_completion_days", 0)))
    if not erasure.get("covers_backups"):
        findings.append("erasure does not cover backups")
    ok = not findings
    summary = "Consent per purpose, portable export, withdrawal <=72h and automated erasure across backups" if ok else "; ".join(findings)
    return {"passed": ok, "summary": summary, "findings": findings}


@check("CCM-11", "C-10", "Privacy", "No merchant portal uses NRIC numbers for lookup or authentication", "arkakyc_portals")
def ccm_11(ev, as_of):
    data = ev["arkakyc_portals"]
    s = data["summary"]
    flagged = [p["portal_id"] for p in data["portals"] if p.get("nric_auth_enabled") or p.get("nric_lookup_enabled")]
    findings = []
    total_flagged = s["sg_portals_with_nric_auth_enabled"]
    if total_flagged > 0:
        findings.append("%d of %d Singapore portals still have NRIC authentication enabled (cutoff %s)" % (
            total_flagged, s["sg_merchant_portals"], data["cutoff"]))
    if flagged:
        findings.append("Sample flagged portals: %s" % ", ".join(flagged))
    ok = not findings
    summary = ("No SG portal uses NRIC for authentication or lookup") if ok else findings[0]
    return {"passed": ok, "summary": summary, "findings": findings}


# ---------------------------------------------------------------------------
# Checks: AI governance
# ---------------------------------------------------------------------------
@check("CCM-12", "C-11", "AI governance", "Automated actions have a human-override SLA, API and tested kill switch", "arkashield_ai")
def ccm_12(ev, as_of):
    a = ev["arkashield_ai"]["agentic_actions"]
    findings = []
    enabled = [name for name, cfg in a.items() if isinstance(cfg, dict) and cfg.get("enabled")]
    for name in enabled:
        cfg = a[name]
        if "override_sla_minutes" in cfg and not cfg.get("override_sla_minutes"):
            findings.append("%s has no documented human-override SLA (measured median override %s min)" % (
                name, cfg.get("measured_median_override_minutes")))
        if cfg.get("override_sla_minutes") and cfg["override_sla_minutes"] > 240:
            findings.append("%s override SLA of %s min is over 4 hours" % (name, cfg["override_sla_minutes"]))
        if cfg.get("override_api") is False:
            findings.append("%s has no override API" % name)
        if cfg.get("kill_switch_tested_days_ago") and cfg["kill_switch_tested_days_ago"] > 90:
            findings.append("%s kill switch tested %d days ago" % (name, cfg["kill_switch_tested_days_ago"]))
    ok = not findings
    summary = "auto_freeze has a documented override SLA, override API and kill switch tested within 90 days" if ok else "; ".join(findings)
    return {"passed": ok, "summary": summary, "findings": findings}


@check("CCM-13", "C-12", "AI governance", "Every production model has a model card and completed impact assessment", "arkashield_ai")
def ccm_13(ev, as_of):
    models = [m for m in ev["arkashield_ai"]["models"] if m["stage"] == "production"]
    findings = []
    for m in models:
        missing = []
        if not m.get("model_card"):
            missing.append("no model card")
        if m.get("impact_assessment") != "complete":
            missing.append("AI impact assessment %s" % m.get("impact_assessment", "missing"))
        if missing:
            findings.append("%s (%s): %s" % (m["id"], m["region"], ", ".join(missing)))
    ok = not findings
    summary = ("All %d production models have a model card and impact assessment" % len(models)) if ok else "; ".join(findings)
    return {"passed": ok, "summary": summary, "findings": findings}


@check("CCM-14", "C-13", "AI governance", "Drift and bias tests run within 90 days and false-positive gap <= 2.0", "arkashield_ai")
def ccm_14(ev, as_of):
    models = [m for m in ev["arkashield_ai"]["models"] if m["stage"] == "production"]
    findings = []
    for m in models:
        b = m["bias_test"]
        probs = []
        if m["last_drift_test_days_ago"] > 90:
            probs.append("drift test %d days ago" % m["last_drift_test_days_ago"])
        if b["last_days_ago"] > 90:
            probs.append("bias test %d days ago" % b["last_days_ago"])
        if b["false_positive_gap_pct"] > 2.0:
            probs.append("false-positive gap %.1f points (limit 2.0)" % b["false_positive_gap_pct"])
        if probs:
            findings.append("%s (%s): %s" % (m["id"], m["region"], ", ".join(probs)))
    ok = not findings
    summary = ("All %d production models tested within 90 days with bias gap <= 2.0 points" % len(models)) if ok else "; ".join(findings)
    return {"passed": ok, "summary": summary, "findings": findings}


@check("CCM-15", "C-14", "AI governance", "Agentic actions are rate-limited, logged with reason codes and have a tested kill switch", "arkashield_ai")
def ccm_15(ev, as_of):
    a = ev["arkashield_ai"]["agentic_actions"]
    log = a.get("action_logging", {})
    guard = a.get("guardrails", {})
    required = {"model_id", "score", "reason_code", "actor", "timestamp"}
    findings = []
    if not log.get("enabled"):
        findings.append("agentic action logging is disabled")
    missing = required - set(log.get("audit_fields", []))
    if missing:
        findings.append("action log missing fields: %s" % ", ".join(sorted(missing)))
    if not log.get("reason_codes"):
        findings.append("action log has no reason codes")
    if not guard.get("max_actions_per_hour"):
        findings.append("no rate limit on agentic actions")
    if not guard.get("human_review_queue"):
        findings.append("no human review queue")
    kill = a.get("auto_freeze", {}).get("kill_switch_tested_days_ago")
    if kill is None or kill > 90:
        findings.append("kill switch test is missing or overdue")
    ok = not findings
    summary = ("Action logging, reason codes, rate limit %d/h, review queue and kill switch test %s days ago" % (
        guard.get("max_actions_per_hour", 0), kill)) if ok else "; ".join(findings)
    return {"passed": ok, "summary": summary, "findings": findings}


# ---------------------------------------------------------------------------
# Checks: third-party risk
# ---------------------------------------------------------------------------
def _iso_date(text):
    return date.fromisoformat(text) if text else None


@check("CCM-16", "C-15", "Third-party risk", "Tier 1 vendors hold a current SOC 2 Type II or ISO 27001 report", "vendors")
def ccm_16(ev, as_of):
    tier1 = [v for v in ev["vendors"]["vendors"] if v["tier"] == "1-critical"]
    findings = []
    for v in tier1:
        dates = [d for d in (_iso_date(v.get("soc2_expiry")), _iso_date(v.get("iso27001_expiry"))) if d]
        if not dates or max(dates) < as_of:
            findings.append("%s: attestation expired on %s" % (
                v["name"], max(dates).isoformat() if dates else "no report on file"))
    ok = not findings
    summary = ("All %d Tier 1 vendors hold a current SOC 2 or ISO 27001 report" % len(tier1)) if ok else "; ".join(findings)
    return {"passed": ok, "summary": summary, "findings": findings}


@check("CCM-17", "C-16", "Third-party risk", "Tier 1 sub-processors have a breach-notice cascade clause of 24 hours or less", "vendors")
def ccm_17(ev, as_of):
    subs = [v for v in ev["vendors"]["vendors"] if v["tier"] == "1-critical" and v.get("data_access") == "sub-processor"]
    findings = []
    for v in subs:
        probs = []
        if not v.get("breach_cascade_clause"):
            probs.append("no breach-notification cascade clause")
        hours = v.get("breach_notify_hours")
        if hours is None:
            probs.append("no breach notice time")
        elif hours > 24:
            probs.append("breach notice %sh exceeds 24h" % hours)
        if probs:
            findings.append("%s: %s" % (v["name"], ", ".join(probs)))
    ok = not findings
    summary = ("All %d Tier 1 sub-processors have a DPA breach cascade within 24h" % len(subs)) if ok else "; ".join(findings)
    return {"passed": ok, "summary": summary, "findings": findings}


@check("CCM-18", "C-17", "Third-party risk", "No unapproved AI tools are in use with company data", "vendors")
def ccm_18(ev, as_of):
    data = ev["vendors"]
    unapproved = [v for v in data["vendors"] if not v.get("approved") or v.get("data_access") == "unapproved"]
    names = sorted({v["name"] for v in unapproved} | set(data["saas_discovery"].get("unapproved_ai_tools", [])))
    findings = []
    for v in unapproved:
        findings.append("%s: %s users in %s, no DPA, discovered via %s" % (
            v["name"], v.get("users", "?"), "/".join(v.get("regions", [])), v.get("discovered_via", "SaaS discovery")))
    if len(names) and not unapproved:
        findings.append("Unapproved tools: %s" % ", ".join(names))
    ok = not findings
    summary = "No unapproved AI tools found in OAuth grants or expenses" if ok else \
        "Shadow AI in use: %s" % ", ".join(names)
    return {"passed": ok, "summary": summary, "findings": findings}


# ---------------------------------------------------------------------------
# Checks: network, patching, malware, logging, backup
# ---------------------------------------------------------------------------
@check("CCM-19", "C-18", "Network", "No admin or database port open to 0.0.0.0/0; GuardDuty and WAF in all regions", "aws_network")
def ccm_19(ev, as_of):
    data = ev["aws_network"]
    findings = []
    for sg in data["security_groups"]:
        for rule in sg.get("ingress", []):
            if rule.get("cidr") == "0.0.0.0/0" and rule.get("port") in ADMIN_PORTS:
                findings.append("%s (%s) allows %s from 0.0.0.0/0" % (sg["id"], sg.get("region"), rule.get("port")))
    gd = {g["region"]: g["enabled"] for g in data.get("guardduty", [])}
    for region in REQUIRED_REGIONS:
        if not gd.get(region):
            findings.append("GuardDuty not enabled in %s" % region)
    if not data.get("waf", {}).get("enabled"):
        findings.append("WAF is not enabled")
    ok = not findings
    summary = "No public admin/DB ports; GuardDuty and WAF enabled in all 3 regions" if ok else "; ".join(findings)
    return {"passed": ok, "summary": summary, "findings": findings}


@check("CCM-20", "C-19", "Vulnerability management", "Critical fixes within 14 days and high fixes within 30 days", "patching_malware")
def ccm_20(ev, as_of):
    data = ev["patching_malware"]
    s = data["summary"]
    findings = []
    if s["open_critical_older_than_sla"] > 0:
        findings.append("%d open critical findings older than %d days" % (s["open_critical_older_than_sla"], data["patch_sla"]["critical_days"]))
    if s["open_high_older_than_30_days"] > 0:
        findings.append("%d open high findings older than 30 days" % s["open_high_older_than_30_days"])
    if not s.get("ecr_scan_on_push_all_repos"):
        findings.append("ECR scan on push is not enabled on all repos")
    ok = not findings
    summary = ("0 critical findings past SLA; %d open high within 30-day window" % s["open_high_findings"]) if ok else "; ".join(findings)
    return {"passed": ok, "summary": summary, "findings": findings}


@check("CCM-21", "C-20", "Endpoint security", "EDR/Defender coverage is 100% on servers and laptops", "patching_malware")
def ccm_21(ev, as_of):
    m = ev["patching_malware"]["malware_protection"]
    findings = []
    pairs = [
        ("Linux servers EDR", m["linux_servers"]["edr_installed"], m["linux_servers"]["total"]),
        ("macOS Jamf", m["macos_laptops"]["jamf_managed"], m["macos_laptops"]["total"]),
        ("macOS Defender", m["macos_laptops"]["defender_installed"], m["macos_laptops"]["total"]),
        ("Windows Intune", m["windows_laptops"]["intune_managed"], m["windows_laptops"]["total"]),
        ("Windows Defender", m["windows_laptops"]["defender_installed"], m["windows_laptops"]["total"]),
    ]
    for label, have, total in pairs:
        if have < total:
            findings.append("%s coverage %d/%d" % (label, have, total))
    if not m["linux_servers"].get("guardduty_malware_protection"):
        findings.append("GuardDuty Malware Protection is off")
    if m.get("last_full_scan_days_ago", 999) > 30:
        findings.append("last full scan %d days ago" % m["last_full_scan_days_ago"])
    ok = not findings
    total = m["linux_servers"]["total"] + m["macos_laptops"]["total"] + m["windows_laptops"]["total"]
    summary = ("100%% coverage on %d endpoints and servers; last scan %d days ago" % (total, m["last_full_scan_days_ago"])) if ok else "; ".join(findings)
    return {"passed": ok, "summary": summary, "findings": findings}


@check("CCM-22", "C-21", "Logging and monitoring", "Org CloudTrail in all regions, immutable archive and enabled alert rules", "logging_backup")
def ccm_22(ev, as_of):
    c = ev["logging_backup"]["cloudtrail"]
    findings = []
    if not c.get("organization_trail"):
        findings.append("no organization CloudTrail trail")
    for region in REQUIRED_REGIONS:
        if region not in c.get("enabled_regions", []):
            findings.append("CloudTrail not enabled in %s" % region)
    if not c.get("log_file_validation"):
        findings.append("log file validation is off")
    if not c.get("archive_object_lock"):
        findings.append("log archive bucket has no object lock")
    if not c.get("archive_public_access_block"):
        findings.append("log archive bucket is not blocked from public access")
    if c.get("retention_days", 0) < 365:
        findings.append("log retention is %d days" % c.get("retention_days", 0))
    enabled_rules = [r for r in c.get("alert_rules", []) if r.get("enabled")]
    if len(enabled_rules) < 4:
        findings.append("only %d alert rules enabled" % len(enabled_rules))
    if not c.get("application_audit_trail", {}).get("enabled"):
        findings.append("application audit trail is off")
    ok = not findings
    summary = ("Org trail in 3 regions, validation on, object lock on, %d alert rules enabled" % len(enabled_rules)) if ok else "; ".join(findings)
    return {"passed": ok, "summary": summary, "findings": findings}


@check("CCM-23", "C-22", "Resilience", "PITR, vault lock in all regions and restore test within 90 days", "logging_backup")
def ccm_23(ev, as_of):
    b = ev["logging_backup"]["backups"]
    findings = []
    for db in b["rds"]:
        if not db.get("pitr"):
            findings.append("%s (%s) has no PITR" % (db["name"], db["region"]))
        if not db.get("vault_lock"):
            findings.append("%s (%s) backup vault has no vault lock" % (db["name"], db["region"]))
        if not db.get("cross_region_copy"):
            findings.append("%s (%s) has no cross-region copy" % (db["name"], db["region"]))
    test = b["last_restore_test"]
    if test["days_ago"] > b.get("restore_test_sla_days", 90):
        findings.append("last restore test was %d days ago on %s (SLA %d days, scope: %s)" % (
            test["days_ago"], test["date"], b.get("restore_test_sla_days", 90), test.get("scope", "unknown")))
    ok = not findings
    summary = ("PITR, vault lock and cross-region copy in all 3 regions; restore test %d days ago" % test["days_ago"]) if ok else "; ".join(findings)
    return {"passed": ok, "summary": summary, "findings": findings}


# ---------------------------------------------------------------------------
# CCM engine
# ---------------------------------------------------------------------------
def run_checks(ev, as_of):
    results = []
    for c in CHECKS:
        out = c["fn"](ev, as_of)
        results.append({
            "id": c["id"], "control": c["control"], "area": c["area"], "title": c["title"],
            "evidence": c["evidence"] + ".json",
            "passed": bool(out["passed"]),
            "status": "PASS" if out["passed"] else "FAIL",
            "summary": out["summary"],
            "findings": out.get("findings", []),
        })
    return results


def evaluate_controls(catalog, results):
    by_control = {}
    for r in results:
        by_control.setdefault(r["control"], []).append(r)
    out = []
    for c in catalog["controls"]:
        rel = by_control.get(c["id"], [])
        if c["type"] == "manual" or not rel:
            status = "MANUAL"
        else:
            status = "PASS" if all(r["passed"] for r in rel) else "FAIL"
        failed = [r["id"] for r in rel if not r["passed"]]
        out.append({
            "id": c["id"], "name": c["name"], "domain": c["domain"], "type": c["type"],
            "owner": c.get("owner", ""), "status": status,
            "checks": [r["id"] for r in rel], "failing_checks": failed,
            "frameworks": c.get("frameworks", {}),
        })
    return out


def evaluate_risks(register, controls):
    ctrl_by_id = {c["id"]: c for c in controls}
    out = []
    for r in register["risks"]:
        inh_l, inh_i = r["likelihood"], r["impact"]
        inh_score = inh_l * inh_i
        planned_l, planned_i = r["residual_likelihood"], r["residual_impact"]
        planned_score = planned_l * planned_i
        mapped = r.get("controls", [])
        failed = []
        unknown = []
        for cid in mapped:
            c = ctrl_by_id.get(cid)
            if c is None:
                unknown.append(cid)
            elif c["status"] == "FAIL":
                failed.append(cid)
        eff_l, eff_i = planned_l, planned_i
        if failed:
            eff_l = min(5, planned_l + 1)
            if len(failed) >= 2:
                eff_i = min(inh_i, planned_i + 1)
        eff_score = eff_l * eff_i
        out.append({
            "id": r["id"], "title": r["title"], "product": r["product"],
            "regions": ", ".join(r.get("regions", [])), "owner": r.get("owner", ""),
            "treatment": r.get("treatment", ""), "due_date": r.get("due_date", ""),
            "status": r.get("status", ""), "driver": r.get("driver", ""),
            "likelihood": inh_l, "impact": inh_i, "inherent_score": inh_score, "inherent_band": band(inh_score),
            "planned_residual_score": planned_score, "planned_residual_band": band(planned_score),
            "residual_likelihood": eff_l, "residual_impact": eff_i,
            "residual_score": eff_score, "residual_band": band(eff_score),
            "mapped_controls": ", ".join(mapped), "failing_controls": ", ".join(failed),
            "unknown_controls": ", ".join(unknown),
            "changed": eff_score != planned_score,
            "failed_count": len(failed),
            "threat": r.get("threat", ""), "vulnerability": r.get("vulnerability", ""),
            "assets": ", ".join(r.get("assets", [])),
        })
    return out


def framework_coverage(catalog):
    rows = {}
    for c in catalog["controls"]:
        for key, ref in c.get("frameworks", {}).items():
            row = rows.setdefault(key, {"key": key, "label": catalog["frameworks"].get(key, key), "controls": []})
            row["controls"].append("%s (%s)" % (c["id"], ref))
    return sorted(rows.values(), key=lambda x: x["key"])


# ---------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------
def md_escape(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def write_markdown(path, ctx):
    reg, checks, controls, risks, fw = ctx["register"], ctx["checks"], ctx["controls"], ctx["risks"], ctx["frameworks"]
    passed = [c for c in checks if c["passed"]]
    failed = [c for c in checks if not c["passed"]]
    c_pass = [c for c in controls if c["status"] == "PASS"]
    c_fail = [c for c in controls if c["status"] == "FAIL"]
    c_manual = [c for c in controls if c["status"] == "MANUAL"]
    band_counts = {}
    for r in risks:
        band_counts.setdefault(r["residual_band"], []).append(r["id"])
    changed = [r for r in risks if r["changed"]]

    lines = []
    add = lines.append
    add("# ArkaPay GRC - Continuous Controls Monitoring Report")
    add("")
    add("- Review date: %s" % REGISTER_DATE)
    add("- System: %s" % reg["system"])
    add("- Method: %s" % reg["method"])
    add("- Control catalog: %s" % ctx["catalog"]["catalog"])
    add("- Evidence: %d files from `%s` (collection mode: %s)" % (
        len(ctx["evidence"]), ctx["evidence_label"], ctx["evidence_mode"]))
    add("")
    add("## Scope, boundaries, and assets")
    add("")
    add("| Trust zone | Components | Trust level |")
    add("|---|---|---|")
    for b in reg.get("boundaries", []):
        add("| %s | %s | %s |" % (md_escape(b["zone"]), md_escape(", ".join(b["components"])), md_escape(b.get("trust", ""))))
    add("")
    add("| Asset | Name | Zone |")
    add("|---|---|---|")
    for a in reg.get("assets", []):
        add("| %s | %s | %s |" % (a["id"], md_escape(a["name"]), md_escape(a.get("zone", ""))))
    add("")
    add("**Risk appetite**")
    add("")
    for k, v in reg.get("risk_appetite", {}).items():
        add("- **%s:** %s" % (k, md_escape(v)))
    add("")
    add("## 1. Executive summary")
    add("")
    add("| Metric | Result |")
    add("|---|---|")
    add("| CCM checks | %d total, **%d PASS**, **%d FAIL** |" % (len(checks), len(passed), len(failed)))
    add("| Automated controls | %d PASS, %d FAIL |" % (len(c_pass), len(c_fail)))
    add("| Manual controls (not covered by CCM) | %d |" % len(c_manual))
    add("| Risks in register | %d across 3 products and 3 regions |" % len(risks))
    for b in ("Critical", "High", "Medium", "Low"):
        add("| Residual risks rated %s | %d |" % (b, len(band_counts.get(b, []))))
    add("| Risks re-rated upward by failed checks | %d of %d |" % (len(changed), len(risks)))
    add("")
    add("**Read this first:** %d checks fail. Those failures lift %d residual risks to a higher band than the planned residual. "
        "The risk register alone understates exposure until these controls are fixed." % (len(failed), len(changed)))
    add("")
    add("### Failing checks and required action")
    add("")
    add("| Check | Control | Area | Finding |")
    add("|---|---|---|---|")
    for c in failed:
        add("| %s | %s | %s | %s |" % (c["id"], c["control"], md_escape(c["area"]), md_escape(c["summary"])))
    add("")
    add("## 2. CCM check results")
    add("")
    add("| Check | Control | Area | Check | Evidence | Status | Result |")
    add("|---|---|---|---|---|---|---|")
    for c in checks:
        add("| %s | %s | %s | %s | `%s` | **%s** | %s |" % (
            c["id"], c["control"], md_escape(c["area"]), md_escape(c["title"]),
            c["evidence"], c["status"], md_escape(c["summary"])))
    add("")
    add("## 3. Control status")
    add("")
    add("| Control | Name | Domain | Type | Status | Checks | Failing checks | Owner |")
    add("|---|---|---|---|---|---|---|---|")
    for c in controls:
        add("| %s | %s | %s | %s | **%s** | %s | %s | %s |" % (
            c["id"], md_escape(c["name"]), md_escape(c["domain"]), c["type"], c["status"],
            ", ".join(c["checks"]) or "-", ", ".join(c["failing_checks"]) or "-", md_escape(c["owner"])))
    add("")
    add("## 4. Risk register roll-up")
    add("")
    add("Planned residual is the rating when mapped controls work as designed. Effective residual adds +1 to likelihood when a mapped CCM check fails, "
        "and +1 to impact when 2 or more mapped controls fail (capped at inherent).")
    add("")
    add("| Risk | Title | Product | Regions | Inherent | Planned residual | Effective residual | Failing controls | Owner |")
    add("|---|---|---|---|---|---|---|---|---|")
    for r in risks:
        add("| %s | %s | %s | %s | %s (%d) | %s (%d) | **%s (%d)** | %s | %s |" % (
            r["id"], md_escape(r["title"]), md_escape(r["product"]), r["regions"],
            r["inherent_band"], r["inherent_score"],
            r["planned_residual_band"], r["planned_residual_score"],
            r["residual_band"], r["residual_score"],
            r["failing_controls"] or "-", md_escape(r["owner"])))
    add("")
    add("### Risks whose effective residual is higher than planned")
    add("")
    add("| Risk | Planned | Effective | Why | Treatment | Due |")
    add("|---|---|---|---|---|")
    for r in changed:
        add("| %s %s | %s (%d) | %s (%d) | Controls failing: %s | %s | %s |" % (
            r["id"], md_escape(r["title"]), r["planned_residual_band"], r["planned_residual_score"],
            r["residual_band"], r["residual_score"], r["failing_controls"], md_escape(r["treatment"]), r["due_date"]))
    add("")
    add("## 5. Framework mapping coverage")
    add("")
    add("| Framework | Controls mapped | Controls |")
    add("|---|---|---|")
    for f in fw:
        add("| %s | %d | %s |" % (md_escape(f["label"]), len(f["controls"]), md_escape(", ".join(f["controls"]))))
    add("")
    add("Mapping note: these are portfolio mappings. Verify exact clause text against the official standard before an audit.")
    add("")
    add("## 6. Evidence inventory")
    add("")
    ev = ctx["evidence"]
    add("| Evidence file | Source | Collected at | Method | Checks using it |")
    add("|---|---|---|---|---|")
    for name in sorted(ev):
        users = [c["id"] for c in checks if c["evidence"] == name + ".json"]
        coll = ev[name].get("collection", {})
        add("| `%s/%s.json` | %s | %s | %s | %s |" % (
            ctx["evidence_label"], name, md_escape(ev[name].get("source", "")),
            ev[name].get("collected_at", "?"), md_escape(coll.get("collector", "direct file")),
            ", ".join(users) or "-"))
    add("")
    add("## 7. Limits of this report")
    add("")
    add("- Evidence files are synthetic extracts unless the manifest says they were collected live. They show the method, not a full live cloud account.")
    add("- A PASS means the sampled evidence meets the rule on the review date. It is not an audit opinion.")
    add("- Manual controls (pen test, risk review, PCI scope, awareness, written standards) have no CCM check and need human evidence.")
    add("- The re-rating rule is a simple deterministic model. It is not a FAIR loss model.")
    add("")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_csvs(out_dir, ctx):
    out_dir.mkdir(parents=True, exist_ok=True)
    risk_cols = ["id", "title", "product", "regions", "inherent_band", "inherent_score",
                 "planned_residual_band", "planned_residual_score", "residual_band", "residual_score",
                 "residual_likelihood", "residual_impact", "mapped_controls", "failing_controls",
                 "owner", "treatment", "due_date", "status", "driver"]
    with open(out_dir / "risk_register_rated.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=risk_cols, extrasaction="ignore")
        w.writeheader()
        for r in ctx["risks"]:
            w.writerow(r)
    ctrl_cols = ["id", "name", "domain", "type", "status", "owner", "checks", "failing_checks"]
    with open(out_dir / "control_status.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=ctrl_cols, extrasaction="ignore")
        w.writeheader()
        for c in ctx["controls"]:
            row = dict(c)
            row["checks"] = " ".join(c["checks"])
            row["failing_checks"] = " ".join(c["failing_checks"])
            w.writerow(row)
    with open(out_dir / "ccm_checks.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["id", "control", "area", "title", "status", "evidence", "summary"],
                           extrasaction="ignore")
        w.writeheader()
        for c in ctx["checks"]:
            w.writerow(c)


# --- minimal XLSX writer (stdlib only) --------------------------------------
def _xml_escape(text):
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(text))
    return html.escape(text, quote=False)


def _col_letter(idx):
    s = ""
    while idx > 0:
        idx, rem = divmod(idx - 1, 26)
        s = chr(65 + rem) + s
    return s


def _cell_xml(ref, value, style=None):
    st = ' s="%d"' % style if style else ""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return '<c r="%s"%s><v>%s</v></c>' % (ref, st, value)
    return '<c r="%s" t="inlineStr"%s><is><t xml:space="preserve">%s</t></is></c>' % (
        ref, st, _xml_escape("" if value is None else value))


def _sheet_xml(rows):
    ncols = max((len(r) for r in rows), default=1)
    widths = [10] * ncols
    for r in rows:
        for i, v in enumerate(r):
            widths[i] = max(widths[i], min(60, len(str("" if v is None else v)) + 2))
    cols = "".join('<col min="%d" max="%d" width="%d" customWidth="1"/>' % (i + 1, i + 1, w)
                   for i, w in enumerate(widths))
    body = []
    for r_idx, row in enumerate(rows, start=1):
        cells = []
        for c_idx, value in enumerate(row, start=1):
            if value is None or value == "":
                continue
            style = 1 if r_idx == 1 else None
            cells.append(_cell_xml("%s%d" % (_col_letter(c_idx), r_idx), value, style))
        body.append('<row r="%d">%s</row>' % (r_idx, "".join(cells)))
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<sheetViews><sheetView workbookViewId="0">'
        '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'
        '</sheetView></sheetViews>'
        '<cols>%s</cols><sheetData>%s</sheetData></worksheet>' % (cols, "".join(body))
    )


def write_xlsx(path, sheets):
    path.parent.mkdir(parents=True, exist_ok=True)
    content_overrides = ""
    wb_sheets = ""
    wb_rels = ""
    sheet_files = {}
    for i, (name, rows) in enumerate(sheets, start=1):
        safe = re.sub(r"[\[\]:*?/\\]", " ", name)[:31]
        wb_sheets += '<sheet name="%s" sheetId="%d" r:id="rId%d"/>' % (_xml_escape(safe), i, i)
        wb_rels += ('<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
                    'Target="worksheets/sheet%d.xml"/>' % (i, i))
        content_overrides += ('<Override PartName="/xl/worksheets/sheet%d.xml" '
                              'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' % i)
        sheet_files["xl/worksheets/sheet%d.xml" % i] = _sheet_xml(rows).encode("utf-8")
    styles_id = len(sheets) + 1
    wb_rels += ('<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" '
                'Target="styles.xml"/>' % styles_id)

    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
        '%s</Types>' % content_overrides
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        '</Relationships>'
    )
    workbook = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets>%s</sheets></workbook>' % wb_sheets
    )
    workbook_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">%s</Relationships>' % wb_rels
    )
    styles = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
        '<fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>'
        '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
        '<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
        '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>'
        '</styleSheet>'
    )
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", content_types)
        z.writestr("_rels/.rels", root_rels)
        z.writestr("xl/workbook.xml", workbook)
        z.writestr("xl/_rels/workbook.xml.rels", workbook_rels)
        z.writestr("xl/styles.xml", styles)
        for name, data in sheet_files.items():
            z.writestr(name, data)


def build_workbook(path, ctx):
    reg, checks, controls, risks, fw = ctx["register"], ctx["checks"], ctx["controls"], ctx["risks"], ctx["frameworks"]
    passed = sum(1 for c in checks if c["passed"])
    failed = len(checks) - passed
    band_counts = {b: 0 for b in ("Critical", "High", "Medium", "Low")}
    for r in risks:
        band_counts[r["residual_band"]] += 1

    summary_rows = [["Metric", "Value"]]
    for k, v in [
        ("Register", reg["register"]), ("System", reg["system"]), ("Review date", REGISTER_DATE),
        ("Method", reg["method"]),
        ("CCM checks total", len(checks)), ("CCM checks PASS", passed), ("CCM checks FAIL", failed),
        ("Controls PASS", sum(1 for c in controls if c["status"] == "PASS")),
        ("Controls FAIL", sum(1 for c in controls if c["status"] == "FAIL")),
        ("Controls MANUAL", sum(1 for c in controls if c["status"] == "MANUAL")),
        ("Risks total", len(risks)),
        ("Residual Critical", band_counts["Critical"]), ("Residual High", band_counts["High"]),
        ("Residual Medium", band_counts["Medium"]), ("Residual Low", band_counts["Low"]),
        ("Risks re-rated upward by failed CCM checks", sum(1 for r in risks if r["changed"])),
        ("Note", "Evidence is synthetic. A PASS is not an audit opinion."),
    ]:
        summary_rows.append([k, v])

    risk_rows = [["Risk ID", "Title", "Product", "Regions", "Assets", "Threat", "Vulnerability",
                  "Likelihood", "Impact", "Inherent Score", "Inherent Band",
                  "Planned Residual Score", "Planned Residual Band",
                  "Effective Residual L", "Effective Residual I", "Effective Residual Score", "Effective Residual Band",
                  "Re-rated by CCM", "Mapped Controls", "Failing Controls", "Owner", "Treatment", "Due Date", "Status"]]
    for r in risks:
        risk_rows.append([r["id"], r["title"], r["product"], r["regions"], r["assets"], r["threat"], r["vulnerability"],
                          r["likelihood"], r["impact"], r["inherent_score"], r["inherent_band"],
                          r["planned_residual_score"], r["planned_residual_band"],
                          r["residual_likelihood"], r["residual_impact"], r["residual_score"], r["residual_band"],
                          "YES" if r["changed"] else "no", r["mapped_controls"], r["failing_controls"] or "-",
                          r["owner"], r["treatment"], r["due_date"], r["status"]])

    ctrl_rows = [["Control ID", "Name", "Domain", "Type", "Status", "Owner", "CCM Checks", "Failing Checks", "Framework Refs"]]
    for c in controls:
        refs = "; ".join("%s: %s" % (k, v) for k, v in sorted(c["frameworks"].items()))
        ctrl_rows.append([c["id"], c["name"], c["domain"], c["type"], c["status"], c["owner"],
                          ", ".join(c["checks"]) or "-", ", ".join(c["failing_checks"]) or "-", refs])

    check_rows = [["Check ID", "Control", "Area", "Check", "Status", "Evidence File", "Summary", "Detail"]]
    for c in checks:
        check_rows.append([c["id"], c["control"], c["area"], c["title"], c["status"], c["evidence"],
                           c["summary"], " | ".join(c["findings"])])

    fw_rows = [["Framework", "Controls Mapped", "Control IDs and References"]]
    for f in fw:
        fw_rows.append([f["label"], len(f["controls"]), "; ".join(f["controls"])])

    ev_rows = [["Evidence File", "Source", "Collected At", "Method", "Checks Using It"]]
    for name in sorted(ctx["evidence"]):
        users = [c["id"] for c in checks if c["evidence"] == name + ".json"]
        coll = ctx["evidence"][name].get("collection", {})
        ev_rows.append(["%s/%s.json" % (ctx["evidence_label"], name),
                        ctx["evidence"][name].get("source", ""),
                        ctx["evidence"][name].get("collected_at", ""),
                        coll.get("collector", "direct file"), ", ".join(users) or "-"])

    scope_rows = [["Trust Zone", "Components", "Trust Level"]]
    for b in reg.get("boundaries", []):
        scope_rows.append([b["zone"], ", ".join(b["components"]), b.get("trust", "")])
    scope_rows.append(["", "", ""])
    scope_rows.append(["Product", "Data Handled", "Trust Zones"])
    for p in reg.get("products", []):
        scope_rows.append([p["name"], p.get("data", ""), p.get("zone", "")])
    scope_rows.append(["", "", ""])
    scope_rows.append(["Asset ID", "Asset Name", "Zone"])
    for a in reg.get("assets", []):
        scope_rows.append([a["id"], a["name"], a.get("zone", "")])
    scope_rows.append(["", "", ""])
    scope_rows.append(["Region", "AWS Region", "Legal Entity", "Data Residency"])
    for r in reg.get("regions", []):
        scope_rows.append([r["code"], r["aws_region"], r["entity"], r["data_residency"]])
    scope_rows.append(["", "", "", ""])
    scope_rows.append(["Risk Appetite Band", "Appetite", ""])
    for k, v in reg.get("risk_appetite", {}).items():
        scope_rows.append([k, v, ""])

    write_xlsx(path, [
        ("Summary", summary_rows),
        ("Scope", scope_rows),
        ("Risks", risk_rows),
        ("Controls", ctrl_rows),
        ("CCM Checks", check_rows),
        ("Framework Map", fw_rows),
        ("Evidence", ev_rows),
    ])


REGISTER_DATE = AS_OF.isoformat()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run ArkaPay CCM checks and write the reports.")
    parser.add_argument("--evidence", metavar="DIR", default=str(EVIDENCE),
                        help="Folder with evidence JSON files (default: evidence/)")
    args = parser.parse_args(argv)
    evidence_dir = Path(args.evidence)
    if not evidence_dir.is_absolute():
        evidence_dir = ROOT / evidence_dir
    if not evidence_dir.is_dir():
        print("Evidence folder not found: %s" % evidence_dir, file=sys.stderr)
        return 1
    register = load_json(DATA / "risk_register.json")
    catalog = load_json(DATA / "controls.json")
    ev = load_evidence(evidence_dir)
    if not ev:
        print("No evidence JSON files found in: %s" % evidence_dir, file=sys.stderr)
        return 1

    checks = run_checks(ev, AS_OF)
    controls = evaluate_controls(catalog, checks)
    risks = evaluate_risks(register, controls)
    fw = framework_coverage(catalog)
    modes = sorted({e.get("collection", {}).get("mode", "direct") for e in ev.values()})
    try:
        evidence_label = str(evidence_dir.resolve().relative_to(ROOT))
    except ValueError:
        evidence_label = str(evidence_dir)
    ctx = {"register": register, "catalog": catalog, "evidence": ev,
           "checks": checks, "controls": controls, "risks": risks, "frameworks": fw,
           "as_of": REGISTER_DATE, "evidence_label": evidence_label,
           "evidence_mode": ", ".join(modes)}

    REPORTS.mkdir(parents=True, exist_ok=True)
    write_markdown(REPORTS / "ccm_report.md", ctx)
    write_csvs(REPORTS / "csv", ctx)
    build_workbook(REPORTS / "arkapay_grc_workbook.xlsx", ctx)

    passed = sum(1 for c in checks if c["passed"])
    print("ArkaPay GRC - CCM run (%s)" % REGISTER_DATE)
    print("=" * 72)
    for c in checks:
        print("  %s  %-4s %-22s %s" % (c["status"], c["id"], c["area"], c["summary"][:90]))
    print("-" * 72)
    print("CCM checks: %d PASS, %d FAIL of %d" % (passed, len(checks) - passed, len(checks)))
    print("Controls:   %d PASS, %d FAIL, %d MANUAL" % (
        sum(1 for c in controls if c["status"] == "PASS"),
        sum(1 for c in controls if c["status"] == "FAIL"),
        sum(1 for c in controls if c["status"] == "MANUAL")))
    band_counts = {}
    for r in risks:
        band_counts[r["residual_band"]] = band_counts.get(r["residual_band"], 0) + 1
    print("Risks:      %d total; effective residual %s; %d re-rated upward by failed checks" % (
        len(risks),
        ", ".join("%s=%d" % (b, band_counts.get(b, 0)) for b in ("Critical", "High", "Medium", "Low")),
        sum(1 for r in risks if r["changed"])))
    print("Evidence:   %s (%s)" % (evidence_label, ", ".join(modes)))
    print("Reports:    %s" % (REPORTS / "ccm_report.md"))
    print("Workbook:   %s" % (REPORTS / "arkapay_grc_workbook.xlsx"))
    print("CSVs:       %s" % (REPORTS / "csv"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
