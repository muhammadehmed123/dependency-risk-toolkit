#!/usr/bin/env python3
"""
dt_onboard_repos.py

One-off / periodic bulk feed script.

What it does:
  1. Discovers every GitLab project accessible to the configured token.
  2. Keeps only those with a root pom.xml (Java/Maven projects).
  3. Shallow-clones each one, runs the CycloneDX Maven plugin to resolve the
     dependency tree and produce a BOM (no full build/test/package needed).
  4. Uploads the BOM to Dependency-Track with autoCreate=true so DT creates
     the project record on first sight — no manual UUID provisioning needed
     even at 500+ repos.

Run with a dedicated service identity, never with personal credentials.

Usage:
  python dt_onboard_repos.py [--repo-list path/to/list.txt] [--dry-run]

If --repo-list is omitted, repos are discovered live via the GitLab API.
Passing a repository list is faster and avoids re-crawling GitLab.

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


def discover_java_projects(cfg: Config) -> list:
    """Page through all GitLab projects, keep only ones with a root pom.xml."""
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
        projects.extend(batch)
        params["page"] += 1

    log.info(f"Found {len(projects)} total GitLab projects, filtering for pom.xml ...")
    java_projects = []
    for p in projects:
        path = p["path_with_namespace"]
        default_branch = p.get("default_branch") or "main"
        enc_path = quote(path, safe="")
        check_url = f"{cfg.gitlab_url}/api/v4/projects/{enc_path}/repository/files/pom.xml"
        r = requests.get(check_url, headers=headers, params={"ref": default_branch})
        if r.status_code == 200:
            java_projects.append({"path": path, "branch": default_branch, "http_url": p["http_url_to_repo"]})

    log.info(f"{len(java_projects)} are Java/Maven projects (root pom.xml present).")
    return java_projects


def load_repo_list(path: str) -> list:
    """Load a plain-text repo list, one 'namespace/project' per line."""
    with open(path) as f:
        return [{"path": line.strip(), "branch": "main"} for line in f if line.strip()]


def build_bom(clone_dir: str) -> str:
    """Run the CycloneDX Maven plugin (dependency resolution only, no package)."""
    cmd = [
        "mvn", "-q", "-B",
        "org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom",
        "-DoutputFormat=json", "-DoutputName=bom",
        "-DincludeDependencyGraph=true", "-DincludeTestScope=false",
    ]
    subprocess.run(cmd, cwd=clone_dir, check=True)
    bom_path = os.path.join(clone_dir, "target", "bom.json")
    if not os.path.exists(bom_path):
        raise FileNotFoundError(f"Expected BOM not found at {bom_path}")
    return bom_path


def onboard_one(cfg: Config, dt: DTClient, repo: dict, dry_run: bool) -> None:
    name = repo["path"].split("/")[-1]
    log.info(f"=== {repo['path']} ===")
    tmp_dir = tempfile.mkdtemp(prefix="dt-onboard-")
    try:
        # Use HTTPS with token embedded — avoids needing an SSH key registered
        # for git operations on this service identity.
        http_url = repo.get("http_url")
        if http_url:
            clone_url = http_url.replace("https://", f"https://oauth2:{cfg.gitlab_token}@")
        else:
            clone_url = f"git@{cfg.gitlab_url.split('//')[-1]}:{repo['path']}.git"
        subprocess.run(
            ["git", "clone", "--depth", "1", "--branch", repo["branch"], clone_url, tmp_dir],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        bom_path = build_bom(tmp_dir)
        if dry_run:
            log.info(f"[dry-run] Would upload BOM for {name}:{repo['branch']}")
            return
        token = dt.upload_bom(project_name=name, project_version=repo["branch"], bom_path=bom_path)
        dt.wait_for_processing(token)
    except subprocess.CalledProcessError as e:
        log.error(f"Skipping {repo['path']}: build/clone failed ({e})")
    except Exception as e:
        log.error(f"Skipping {repo['path']}: {e}")
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo-list", help="Path to a plain-text file of namespace/project entries")
    parser.add_argument("--dry-run", action="store_true", help="Discover/build but skip the DT upload")
    args = parser.parse_args()

    cfg = Config.from_env(need_gitlab=(args.repo_list is None))
    dt = DTClient(cfg)

    repos = load_repo_list(args.repo_list) if args.repo_list else discover_java_projects(cfg)

    log.info(f"Onboarding {len(repos)} repos into Dependency-Track ({cfg.dtrack_url}) ...")
    for repo in repos:
        onboard_one(cfg, dt, repo, args.dry_run)

    log.info("Bulk onboarding complete.")


if __name__ == "__main__":
    sys.exit(main())
