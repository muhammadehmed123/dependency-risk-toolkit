#!/usr/bin/env python3
"""
dt_scan_all_branches.py

Bulk / on-demand utility to scan all branches.

Unlike dt_scan_and_notify.py (which only ever scans whatever single branch
triggered a CI pipeline run), this script backfills EVERY existing branch of
a project, or of every Java/Maven project in GitLab, into Dependency-Track in
one go. This is what makes a project's full branch list actually show up in
the DT UI dropdown, since DT only displays branches it has real scan data
for.

This is a manual/operational tool, not something CI calls automatically, and
does not touch Jira or email at all — it only feeds BOMs into DT.

Usage:
  # Scan every branch of a single project
  python dt_scan_all_branches.py --project example-group/example-project

  # Scan every branch of every Java/Maven project GitLab exposes to this token
  python dt_scan_all_branches.py --all

  # See what would run without actually uploading anything
  python dt_scan_all_branches.py --project example-group/example-project --dry-run

Run with a dedicated service identity, never with personal credentials.

Required env vars: DTRACK_URL, DTRACK_API_KEY, GITLAB_URL, GITLAB_TOKEN
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import quote

import requests

from dt_common import Config, DTClient, log


def list_branches(cfg: Config, project_path: str) -> list:
    """Return every branch name for a project."""
    enc_path = quote(project_path, safe="")
    url = f"{cfg.gitlab_url}/api/v4/projects/{enc_path}/repository/branches"
    headers = {"PRIVATE-TOKEN": cfg.gitlab_token}
    branches, page = [], 1
    while True:
        resp = requests.get(url, headers=headers, params={"per_page": 100, "page": page})
        resp.raise_for_status()
        batch = resp.json()
        if not batch:
            break
        branches.extend(b["name"] for b in batch)
        page += 1
    return branches


def has_pom(cfg: Config, project_path: str, branch: str) -> bool:
    enc_path = quote(project_path, safe="")
    url = f"{cfg.gitlab_url}/api/v4/projects/{enc_path}/repository/files/pom.xml"
    headers = {"PRIVATE-TOKEN": cfg.gitlab_token}
    r = requests.get(url, headers=headers, params={"ref": branch})
    return r.status_code == 200


def discover_java_projects(cfg: Config) -> list:
    """Same discovery logic as dt_onboard_repos.py — every project with a root pom.xml."""
    projects = []
    url = f"{cfg.gitlab_url}/api/v4/projects"
    headers = {"PRIVATE-TOKEN": cfg.gitlab_token}
    params = {"membership": "true", "per_page": 100, "page": 1}

    while True:
        resp = requests.get(url, headers=headers, params=params)
        resp.raise_for_status()
        batch = resp.json()
        if not batch:
            break
        projects.extend(p["path_with_namespace"] for p in batch)
        params["page"] += 1

    java_projects = [p for p in projects if has_pom(cfg, p, "main") or has_pom(cfg, p, "master")]
    log.info(f"Found {len(java_projects)} Java/Maven project(s) across the portfolio.")
    return java_projects


def build_bom(clone_dir: str) -> str:
    """Run the CycloneDX Maven plugin (dependency resolution only, no package)."""
    cmd = [
        "mvn", "-q", "-B",
        "org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom",
        "-DoutputFormat=json", "-DoutputName=bom",
        "-DincludeDependencyGraph=true", "-DincludeTestScope=false",
    ]
    subprocess.run(cmd, cwd=clone_dir, check=True, shell=(os.name == "nt"))
    bom_path = os.path.join(clone_dir, "target", "bom.json")
    if not os.path.exists(bom_path):
        raise FileNotFoundError(f"Expected BOM not found at {bom_path}")
    return bom_path


def scan_one_branch(cfg: Config, dt: DTClient, project_path: str, branch: str, dry_run: bool) -> None:
    name = project_path.split("/")[-1]
    log.info(f"=== {project_path} @ {branch} ===")
    tmp_dir = tempfile.mkdtemp(prefix="dt-branch-scan-")
    try:
        clone_url = f"https://oauth2:{cfg.gitlab_token}@{cfg.gitlab_url.split('//')[-1]}/{project_path}.git"
        subprocess.run(
            ["git", "clone", "--depth", "1", "--branch", branch, clone_url, tmp_dir],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        if not os.path.exists(os.path.join(tmp_dir, "pom.xml")):
            log.info(f"No pom.xml on branch {branch}, skipping.")
            return
        bom_path = build_bom(tmp_dir)
        if dry_run:
            log.info(f"[dry-run] Would upload BOM for {name}:{branch}")
            return
        token = dt.upload_bom(project_name=name, project_version=branch, bom_path=bom_path)
        dt.wait_for_processing(token)
    except subprocess.CalledProcessError as e:
        log.error(f"Skipping {project_path}@{branch}: build/clone failed ({e})")
    except Exception as e:
        log.error(f"Skipping {project_path}@{branch}: {e}")
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", help="Single project path, e.g. example-group/example-project")
    parser.add_argument("--all", action="store_true", help="Scan every branch of every Java/Maven project")
    parser.add_argument("--dry-run", action="store_true", help="Discover/build but skip the DT upload")
    args = parser.parse_args()

    if not args.project and not args.all:
        log.error("Specify either --project <namespace/name> or --all.")
        sys.exit(-1)

    cfg = Config.from_env(need_gitlab=True)
    dt = DTClient(cfg)

    project_paths = [args.project] if args.project else discover_java_projects(cfg)

    total_branches = 0
    for project_path in project_paths:
        branches = list_branches(cfg, project_path)
        log.info(f"{project_path}: {len(branches)} branch(es) found.")
        for branch in branches:
            scan_one_branch(cfg, dt, project_path, branch, args.dry_run)
            total_branches += 1

    log.info(f"Done. Scanned {total_branches} branch(es) across {len(project_paths)} project(s).")


if __name__ == "__main__":
    sys.exit(main())
