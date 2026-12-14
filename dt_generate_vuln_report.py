#!/usr/bin/env python3
"""
dt_generate_vuln_report.py

Generates a vulnerability report from Dependency-Track.

Generates a per-project vulnerability report from Dependency-Track:
- Defaults to a project's "master" branch/version, or a branch you specify
- Lists vulnerabilities sorted by severity, then by date found
- Shows the exact dependency version currently in use
- Best-effort: flags whether the dependency is direct or transitive
  (DT's API doesn't expose a full "introduced by" dependency chain in
  this version, so transitive ones are labeled without a parent)
- Best-effort: attempts to extract a "fixed in" version from the
  vulnerability's own description/references text — this is not a
  structured field DT provides, so it is genuinely best-effort and will
  often say "not available"
- Exports as CSV, so it can be opened directly or handed to further
  analysis (e.g. estimating fix effort)

Usage:
  # One project, defaults to master (falls back to main if no master)
  python dt_generate_vuln_report.py --project example-project

  # One project, a specific branch
  python dt_generate_vuln_report.py --project example-project --branch main

  # Every project, each on its own default branch
  python dt_generate_vuln_report.py --all

Required env vars: DTRACK_URL, DTRACK_API_KEY
"""

import argparse
import csv
import os
import sys
from datetime import datetime, timezone

from dt_common import (
    Config, DTClient, log,
    build_dependency_lookup, is_direct_dependency, get_direct_purls, fetch_ghsa_fixed_version,
    build_full_introduction_chain, build_grouped_remediation,
)


def resolve_branch(dt: DTClient, project_name: str, branch: str = None) -> str:
    """Default to 'master', fall back to 'main' if master doesn't exist."""
    if branch:
        return branch
    if dt.lookup_project(project_name, "master"):
        return "master"
    if dt.lookup_project(project_name, "main"):
        return "main"
    return "master"  # let it fail loudly downstream if truly neither exists


def build_report_rows(dt: DTClient, project_name: str, branch: str) -> list:
    project_uuid = dt.lookup_project(project_name, branch)
    if not project_uuid:
        log.warning(f"{project_name}:{branch} not found in Dependency-Track, skipping.")
        return []

    findings = dt.get_findings(project_uuid)
    direct_purls = get_direct_purls(dt, project_uuid)
    dep_lookup = build_dependency_lookup(dt, project_uuid)

    # Real bug caught 2026-09-04: this report used to compute each
    # finding's fix version in isolation, so library-family members
    # (Spring, Netty, Jackson, etc.) could get different, conflicting
    # recommended versions in the same report, a combination that was
    # never actually released. Reusing the same, already-proven grouping
    # function the live scan notifications use fixes this properly,
    # instead of re-implementing the same logic a second time here.
    grouped = build_grouped_remediation(findings, "", branch, dep_lookup, direct_purls)
    family_fix_version = {}
    for g in grouped:
        for artifact_name in g["artifact_names"]:
            family_fix_version[artifact_name] = g["fixed_version"]

    rows = []
    for f in findings:
        comp = f.get("component", {})
        vuln = f.get("vulnerability", {})
        published_ms = vuln.get("published")
        published = (
            datetime.fromtimestamp(published_ms / 1000, tz=timezone.utc).strftime("%Y-%m-%d")
            if published_ms else "unknown"
        )
        purl = comp.get("purl", "")
        chain = build_full_introduction_chain(purl, dep_lookup)
        if chain:
            dependency_type = f"Introduced via {' -> '.join(chain)}"
        else:
            dependency_type = is_direct_dependency(purl, direct_purls)
        vuln_id = vuln.get("vulnId", "")
        comp_name = comp.get("name", "")
        # Use the real, family-aware version computed once above, instead
        # of looking this finding's fix version up in isolation.
        fixed_version = family_fix_version.get(comp_name, "not available")
        purl_full = comp.get("purl", "")
        classifier = ""
        if "classifier=" in purl_full:
            classifier = purl_full.split("classifier=")[1].split("&")[0]
        component_label = f"{comp.get('name')} ({classifier})" if classifier else comp.get("name", "")

        rows.append({
            "project": project_name,
            "branch": branch,
            "severity": vuln.get("severity", "UNKNOWN"),
            "severity_rank": vuln.get("severityRank", 99),
            "cvss_score": DTClient.finding_cvss(f),
            "date_found": published,
            "vulnerability_id": vuln_id,
            "vulnerability_link": (
                f"https://github.com/advisories/{vuln_id}"
                if str(vuln_id).startswith("GHSA")
                else f"https://nvd.nist.gov/vuln/detail/{vuln_id}"
                if str(vuln_id).startswith("CVE")
                else ""
            ),
            "component": component_label,
            "current_version": comp.get("version", ""),
            "dependency_type": dependency_type,
            "fixed_version_guess": fixed_version,
        })

    rows.sort(key=lambda r: (r["severity_rank"], r["date_found"]))
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", help="Single project name")
    parser.add_argument("--branch", help="Branch/version (defaults to master, falls back to main)")
    parser.add_argument("--all", action="store_true", help="Report on every known project")
    parser.add_argument("--output", default="vulnerability_report.csv", help="Output CSV path")
    args = parser.parse_args()

    if not args.project and not args.all:
        log.error("Specify either --project <name> or --all.")
        sys.exit(-1)

    cfg = Config.from_env()
    dt = DTClient(cfg)

    all_rows = []
    if args.all:
        unique_names = sorted(set(p["name"] for p in dt.list_all_projects()))
        log.info(f"Found {len(unique_names)} unique project name(s) (deduplicated from per-branch entries).")
        for name in unique_names:
            branch = resolve_branch(dt, name, args.branch)
            all_rows.extend(build_report_rows(dt, name, branch))
    else:
        branch = resolve_branch(dt, args.project, args.branch)
        all_rows = build_report_rows(dt, args.project, branch)

    all_rows.sort(key=lambda r: (r["severity_rank"], r["date_found"]))

    if not all_rows:
        log.warning("No findings to report.")
        return

    fieldnames = [
        "project", "branch", "severity", "cvss_score", "date_found", "vulnerability_id",
        "vulnerability_link", "component", "current_version",
        "dependency_type", "fixed_version_guess",
    ]
    with open(args.output, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(all_rows)

    log.info(f"Wrote {len(all_rows)} row(s) to {args.output}")


if __name__ == "__main__":
    sys.exit(main())
