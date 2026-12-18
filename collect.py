#!/usr/bin/env python3
"""
ArkaPay GRC - Evidence Collector
================================
Standard library only. Run:  python3 collect.py

What it does:
1. Gathers the 10 evidence sets that ccm.py checks.
2. Stamps each file with its collector, mode, source and collection time.
3. Writes a dated snapshot (default: evidence/snapshots/<YYYY-MM-DD>/)
   and a manifest.json with a SHA-256 hash of every evidence file.

Modes for each evidence set:
- sample  : bundled synthetic extract in evidence/ (default, no accounts)
- export  : provider export JSON from --exports-dir (same field names as evidence/)
- live    : GitHub REST API for github_org only (--github-org ORG). The token
            comes from GITHUB_TOKEN, GH_TOKEN, or the gh CLI.

Then run the checks on the snapshot:
    python3 ccm.py --evidence evidence/snapshots/<date>
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import ccm

ROOT = Path(__file__).resolve().parent
SNAPSHOTS = ccm.EVIDENCE / "snapshots"
GITHUB_API = "https://api.github.com"
_MISSING = object()

# Each evidence set: the top-level keys ccm.py reads, and the default source text.
EVIDENCE_SETS = {
    "okta_identity": {
        "required": ["users", "admin_accounts", "terminated_contractors"],
        "source": "Okta Admin API, HR roster, GitHub org member export",
    },
    "github_org": {
        "required": ["total_repos", "summary", "open_secret_alerts"],
        "source": "GitHub Enterprise Cloud organization API and audit log stream",
    },
    "aws_storage": {
        "required": ["s3_buckets", "rds_instances"],
        "source": "AWS Config advanced query and S3 / RDS / KMS inventory",
    },
    "arkakyc_privacy": {
        "required": ["consent", "erasure_workflow"],
        "source": "ArkaKYC privacy workflow export",
    },
    "arkakyc_portals": {
        "required": ["summary", "portals", "cutoff"],
        "source": "ArkaKYC merchant portal inventory",
    },
    "arkashield_ai": {
        "required": ["agentic_actions", "models"],
        "source": "ArkaShield AI model registry and agent configuration export",
    },
    "vendors": {
        "required": ["vendors", "saas_discovery"],
        "source": "TPRM register, OAuth app inventory, expense system export",
    },
    "aws_network": {
        "required": ["security_groups", "guardduty", "waf"],
        "source": "AWS Config security group, GuardDuty and WAF inventory",
    },
    "patching_malware": {
        "required": ["summary", "patch_sla", "malware_protection"],
        "source": "Vulnerability scanner, ECR scan and endpoint management export",
    },
    "logging_backup": {
        "required": ["cloudtrail", "backups"],
        "source": "CloudTrail organization export, S3 log archive config, AWS Backup, restore test log",
    },
}


def validate(name, data):
    missing = [k for k in EVIDENCE_SETS[name]["required"] if k not in data]
    if missing:
        raise ValueError("%s is missing required keys: %s" % (name, ", ".join(missing)))


# ---------------------------------------------------------------------------
# Live GitHub collector
# ---------------------------------------------------------------------------
def github_token():
    for key in ("GITHUB_TOKEN", "GH_TOKEN"):
        val = os.environ.get(key)
        if val and val.strip():
            return val.strip()
    try:
        out = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=10)
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return None


class GitHubClient:
    def __init__(self, token):
        self.token = token
        self.warnings = []

    def warn(self, text):
        if len(self.warnings) < 20:
            self.warnings.append(text)

    def _request(self, url):
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "arkapay-evidence-collector",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read().decode("utf-8")
            link = resp.headers.get("Link") or ""
        next_url = None
        for part in link.split(","):
            if 'rel="next"' in part:
                next_url = part.split(";")[0].strip().strip("<>")
        return (json.loads(body) if body else None), next_url

    def get(self, path, allow_404=False, optional=False):
        url = path if path.startswith("http") else GITHUB_API + path
        clean = path.split("?")[0]
        try:
            data, next_url = self._request(url)
            return data, next_url
        except urllib.error.HTTPError as exc:
            if exc.code == 404 and allow_404:
                return _MISSING, None
            if optional and exc.code in (403, 404, 451):
                self.warn("%s -> HTTP %d (no access or missing token scope)" % (clean, exc.code))
                return _MISSING, None
            raise RuntimeError("GitHub API error on %s: HTTP %d" % (clean, exc.code))
        except urllib.error.URLError as exc:
            raise RuntimeError("Cannot reach the GitHub API: %s" % exc.reason)

    def get_all(self, path, optional=False):
        items = []
        url = path
        while url:
            data, next_url = self.get(url, optional=optional)
            if data is _MISSING:
                return _MISSING
            if isinstance(data, list):
                items.extend(data)
            elif data is not None:
                items.append(data)
            url = next_url
        return items


def collect_github_live(org, token):
    """Read repo settings and alerts for a GitHub org and build github_org evidence."""
    client = GitHubClient(token)
    if not token:
        client.warn("No GitHub token found. Set GITHUB_TOKEN or log in with gh. "
                    "Private repos and repo settings will not be visible.")

    repos = client.get_all("/orgs/%s/repos?per_page=100&type=all" % org, optional=True)
    if repos is _MISSING:
        repos = client.get_all("/users/%s/repos?per_page=100&type=owner" % org, optional=True)
    if repos is _MISSING:
        raise RuntimeError("Cannot list repositories for %r. Check the org name and token." % org)

    rows = []
    for repo in sorted(repos, key=lambda r: r.get("name", "")):
        full = repo["full_name"]
        branch = repo.get("default_branch") or "main"
        prot = client.get("/repos/%s/branches/%s/protection" % (full, branch),
                          allow_404=True, optional=True)
        protected = prot is not _MISSING and isinstance(prot, dict)
        signed = bool(protected and ((prot.get("required_signatures") or {}).get("enabled")))
        sa = repo.get("security_and_analysis") or {}

        def enabled(key):
            return (sa.get(key) or {}).get("status") == "enabled"

        rows.append({
            "full_name": full,
            "name": repo.get("name", ""),
            "visibility": repo.get("visibility", "private" if repo.get("private") else "public"),
            "default_branch": branch,
            "branch_protection": protected,
            "signed_commits": signed,
            "secret_scanning": enabled("secret_scanning"),
            "push_protection": enabled("secret_scanning_push_protection"),
            "code_scanning": enabled("code_scanning"),
        })

    # Open secret-scanning alerts: try the org endpoint, then fall back per repo.
    secret_alerts = client.get_all(
        "/orgs/%s/secret-scanning/alerts?state=open&per_page=100" % org, optional=True)
    if secret_alerts is _MISSING:
        secret_alerts = []
        for r in rows:
            part = client.get_all(
                "/repos/%s/secret-scanning/alerts?state=open&per_page=100" % r["full_name"],
                optional=True)
            if part is not _MISSING:
                for a in part:
                    item = dict(a)
                    item.setdefault("repository", {"name": r["name"]})
                    secret_alerts.append(item)

    # Open critical code-scanning alerts: same pattern.
    critical_alerts = client.get_all(
        "/orgs/%s/code-scanning/alerts?state=open&severity=critical&per_page=100" % org,
        optional=True)
    if critical_alerts is _MISSING:
        critical_alerts = []
        for r in rows:
            part = client.get_all(
                "/repos/%s/code-scanning/alerts?state=open&severity=critical&per_page=100"
                % r["full_name"], optional=True)
            if part is not _MISSING:
                critical_alerts.extend(part)

    outside = client.get_all("/orgs/%s/outside_collaborators?per_page=100" % org, optional=True)
    outside_count = 0 if outside is _MISSING else len(outside)

    alert_rows = []
    for a in secret_alerts:
        repo_info = a.get("repository") or {}
        alert_rows.append({
            "type": a.get("secret_type_display_name") or a.get("secret_type") or "unknown",
            "repo": repo_info.get("name") or "unknown",
            "url": a.get("html_url", ""),
        })

    summary = {
        "repos_with_branch_protection": sum(1 for r in rows if r["branch_protection"]),
        "repos_requiring_signed_commits": sum(1 for r in rows if r["signed_commits"]),
        "repos_with_secret_scanning": sum(1 for r in rows if r["secret_scanning"]),
        "repos_with_push_protection": sum(1 for r in rows if r["push_protection"]),
        "repos_with_code_scanning": sum(1 for r in rows if r["code_scanning"]),
        "open_secret_scanning_alerts": len(secret_alerts),
        "open_critical_code_scanning_alerts": len(critical_alerts),
        "outside_collaborators_active": outside_count,
    }
    keep = ("name", "visibility", "default_branch", "branch_protection", "signed_commits",
            "secret_scanning", "push_protection", "code_scanning")
    return {
        "source": "GitHub REST API (live collection) for org %s" % org,
        "org": org,
        "total_repos": len(rows),
        "summary": summary,
        "open_secret_alerts": alert_rows[:25],
        "sample_repos": [{k: r[k] for k in keep} for r in rows[:6]],
        "warnings": client.warnings,
    }


# ---------------------------------------------------------------------------
# Collection run
# ---------------------------------------------------------------------------
def iso_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_hex(payload):
    return hashlib.sha256(payload).hexdigest()


def rel_to_root(path):
    try:
        return str(path.resolve().relative_to(ROOT))
    except ValueError:
        return str(path)


def checks_for(name):
    return [c["id"] for c in ccm.CHECKS if c["evidence"] == name + ".json"]


def collect(args):
    stamp = iso_now()
    if args.out:
        out_dir = Path(args.out)
        if not out_dir.is_absolute():
            out_dir = ROOT / out_dir
    else:
        out_dir = SNAPSHOTS / stamp[:10]
    out_dir.mkdir(parents=True, exist_ok=True)

    exports_dir = None
    if args.exports_dir:
        exports_dir = Path(args.exports_dir)
        if not exports_dir.is_absolute():
            exports_dir = ROOT / exports_dir
        if not exports_dir.is_dir():
            raise ValueError("Exports folder not found: %s" % exports_dir)

    print("ArkaPay GRC - evidence collection")
    print("=" * 78)

    files = []
    for name, spec in EVIDENCE_SETS.items():
        warnings = []
        if name == "github_org" and args.github_org:
            data = collect_github_live(args.github_org, github_token())
            mode, collector = "live", "github_live"
            warnings = data.pop("warnings", [])
        elif exports_dir and (exports_dir / (name + ".json")).exists():
            data = ccm.load_json(exports_dir / (name + ".json"))
            mode, collector = "export", "export_file"
        else:
            data = ccm.load_json(ccm.EVIDENCE / (name + ".json"))
            mode, collector = "sample", "bundled_sample"

        validate(name, data)
        data["collected_at"] = stamp
        data.setdefault("source", spec["source"])
        collection = {"collector": collector, "mode": mode, "collected_at": stamp}
        if name == "github_org" and args.github_org:
            collection["org"] = args.github_org
        if warnings:
            collection["warnings"] = warnings
        data["collection"] = collection

        payload = (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        (out_dir / (name + ".json")).write_bytes(payload)

        entry = {
            "name": name,
            "file": name + ".json",
            "mode": mode,
            "collector": collector,
            "source": data.get("source", ""),
            "collected_at": stamp,
            "sha256": sha256_hex(payload),
            "checks": checks_for(name),
        }
        if warnings:
            entry["warnings"] = warnings
        files.append(entry)

        for w in warnings:
            print("  ! %s: %s" % (name, w))
        print("  %-7s %-19s %-18s %s" % (
            mode, name, ",".join(entry["checks"]), entry["sha256"][:16]))

    manifest = {
        "snapshot": rel_to_root(out_dir),
        "collected_at": stamp,
        "collector_tool": "collect.py",
        "files": files,
    }
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
                             encoding="utf-8")

    modes = sorted({f["mode"] for f in files})
    print("-" * 78)
    print("Files:    %d (%s)" % (len(files), ", ".join(modes)))
    print("Snapshot: %s" % out_dir)
    print("Manifest: %s" % manifest_path)
    print("Next:     python3 ccm.py --evidence %s" % rel_to_root(out_dir))
    if any(f["mode"] == "sample" for f in files):
        print("Note: sample files are synthetic ArkaPay extracts. Live collection covers github_org only.")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Collect CCM evidence and save a dated snapshot with a hash manifest.")
    parser.add_argument("--github-org", metavar="ORG",
                        help="Collect github_org evidence live from this GitHub org (REST API)")
    parser.add_argument("--exports-dir", metavar="DIR",
                        help="Read provider export JSON files from this folder")
    parser.add_argument("--out", metavar="DIR",
                        help="Snapshot folder (default: evidence/snapshots/<YYYY-MM-DD>)")
    args = parser.parse_args(argv)
    try:
        collect(args)
    except (RuntimeError, ValueError, OSError) as exc:
        print("Collection failed: %s" % exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
