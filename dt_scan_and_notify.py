#!/usr/bin/env python3
"""
dt_scan_and_notify.py

Per-build CI script. Invoked from
.gitlab-ci.yml as a single call — all logic lives here, not in YAML.

What it does, in order:
  1. Builds a CycloneDX BOM for the current project (cyclonedx-maven-plugin)
     and uploads it to Dependency-Track (autoCreate=true).
  2. Waits for DT's async analysis to finish, then pulls the current finding
     set for this project:version.
  3. Diffs against the finding set from the previous run (cached to disk,
     keyed per project+branch) to isolate NEW findings only — this build's
     comment/email should never re-report the whole standing backlog.
  4. Splits new findings into two buckets:
       a) new vulnerable DEPENDENCY introduced by this commit
       b) newly-disclosed CVE on a dependency that already existed
     Only bucket (a), and only when CVSS > threshold, triggers a Jira
     comment on the ticket referenced in the commit message — because the
     committer didn't cause (b), and shouldn't be pinged as if they did.
     Bucket (b) is left for the separate portfolio-wide digest job.
  5. If a newly-introduced dependency exceeds BLOCK_THRESHOLD, exits -1.
     Whether that stops the pipeline is decided by CI config, not here:
     with allow_failure: true the job reports a warning and blocks nobody.
     Notifications in steps 4 and 6 are sent either way.
  6. Always emails the committing developer a plain-language summary of the
     current scan (all findings, not just new ones), independent of whether
     any threshold was breached.

Usage (from .gitlab-ci.yml):
  python dt_scan_and_notify.py

Required env vars (see dt_common.py for full list):
  DTRACK_URL, DTRACK_API_KEY, CVSS_THRESHOLD,
  JIRA_URL, JIRA_API_TOKEN, JIRA_USER_EMAIL,
  SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM,
  CI_PROJECT_NAME, CI_COMMIT_REF_NAME, CI_COMMIT_MESSAGE,
  CI_COMMIT_AUTHOR_EMAIL, CACHE_DIR (optional, defaults to .dtrack-cache)
"""

import json
import os
import re
import smtplib
import subprocess
import sys
from email.mime.text import MIMEText
from typing import Optional

import requests

from dt_common import (
    Config, DTClient, format_findings_markdown, log,
    build_dependency_lookup, get_direct_purls, build_grouped_remediation,
    get_real_direct_dependencies,
)

TICKET_PATTERN = re.compile(r"\b([A-Za-z]+-\d+)\b")


def build_bom() -> Optional[str]:
    cmd = [
        "mvn", "-q", "-B",
        "org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom",
        "-DoutputFormat=json", "-DoutputName=bom",
        "-DincludeDependencyGraph=true", "-DincludeTestScope=false",
    ]
    # On Windows, "mvn" is actually mvn.cmd — subprocess.run() with a list
    # of args can't locate .cmd/.bat files unless run through the shell.
    subprocess.run(cmd, check=True, shell=(os.name == "nt"))
    bom_path = os.path.join("target", "bom.json")
    if not os.path.exists(bom_path):
        # The CycloneDX plugin deliberately skips BOM generation for a module
        # configured to skip deploy (e.g. maven.deploy.skip=true), a
        # normal, valid setup for some internal modules. The Maven build
        # itself succeeds in this case. There's nothing to scan here, not
        # an error. Returning
        # None (not raising) lets main() skip cleanly instead of crashing
        # with a confusing error for something that isn't actually broken.
        #
        # This only changes what happens when the file is genuinely
        # missing — every project where the BOM does get created (the
        # normal case) is completely unaffected by this change.
        log.info(
            f"No BOM produced at {bom_path}. Expected if this module is "
            "configured to skip deploy — the scan step skips such modules "
            "on purpose. Nothing to scan for this build."
        )
        return None
    return bom_path


def get_commit_author_email() -> str:
    """Get the actual committing developer's email directly from git — this is
    the exact person the ticket wants notified, and doesn't depend on GitLab
    exposing CI_COMMIT_AUTHOR_EMAIL (some instances don't). Falls back to
    GitLab's predefined variables only if git itself is unavailable for some
    reason (e.g. shallow clone with no logs)."""
    try:
        result = subprocess.run(
            ["git", "log", "-1", "--format=%ae"],
            check=True, capture_output=True, text=True,
        )
        email = result.stdout.strip()
        if email:
            return email
    except Exception as e:
        log.warning(f"Could not read commit author email from git log: {e}")
    return os.environ.get("CI_COMMIT_AUTHOR_EMAIL") or os.environ.get("GITLAB_USER_EMAIL")


def extract_ticket(commit_message: str):
    match = TICKET_PATTERN.search(commit_message)
    return match.group(1).upper() if match else None


def load_cache(cache_path: str) -> dict:
    if os.path.exists(cache_path):
        with open(cache_path) as f:
            return json.load(f)
    return {}


def save_cache(cache_path: str, findings: list) -> None:
    os.makedirs(os.path.dirname(cache_path), exist_ok=True)
    keyed = {DTClient.finding_key(f): f for f in findings}
    with open(cache_path, "w") as f:
        json.dump(keyed, f)


def classify_new_findings(current: list, previous_keys: set):
    """Split brand-new findings into (new_dependency, new_cve_on_existing_dependency).

    Heuristic: if the *component* (name@version) was already present in the
    previous finding set under a different vulnerability, the dependency
    itself isn't new — a CVE was newly disclosed against it. If the
    component itself wasn't present before at all, this commit introduced it.
    """
    previous_components = {k.split("::")[0] for k in previous_keys}
    new_dependency, new_cve_existing = [], []
    for f in current:
        key = DTClient.finding_key(f)
        if key in previous_keys:
            continue  # not new at all
        component = key.split("::")[0]
        if component in previous_components:
            new_cve_existing.append(f)
        else:
            new_dependency.append(f)
    return new_dependency, new_cve_existing


def build_jira_comment_adf(findings: list, project: str, ref: str, project_url: str, dep_lookup: dict, direct_purls: set, real_direct_names: set = None) -> dict:
    """Build a properly formatted ADF (Atlassian Document Format) comment body:
    a heading, a real bullet list, one item per unique library (not per
    individual finding), worst-severity first.

    Grouping matters here for a real, practical reason: a large real-world
    project can have dozens of individual findings on the same handful of
    libraries. Listing every one separately can push the comment past
    Jira's own hard content size limit, and it's not useful
    either way, since one upgrade fixes every issue on that library at
    once. Each group still shows the real recommended fix version, whether
    it's direct or introduced by something else, and a real link to the
    project's own pom.xml on this branch."""
    grouped = build_grouped_remediation(findings, project_url, ref, dep_lookup, direct_purls, real_direct_names)

    list_items = []
    for g in grouped:
        detail_line = f"Upgrade to {g['fixed_version']}"
        if g.get("breaking_change"):
            detail_line += " (⚠️ major version jump, likely breaking changes, review before applying)"
        detail_line += f"  {g['origin']}"
        if g["file_link"]:
            detail_line += f"  {g['file_link']}"

        list_items.append({
            "type": "listItem",
            "content": [
                {
                    "type": "paragraph",
                    "content": [
                        {"type": "text", "text": g["name"], "marks": [{"type": "strong"}]},
                        {"type": "text", "text": f" — {g['worst_severity']} (CVSS {g['worst_cvss']}), resolves {g['issue_count']} known issue(s)"},
                    ],
                },
                {
                    "type": "paragraph",
                    "content": [{"type": "text", "text": detail_line}],
                },
            ],
        })

    return {
        "type": "doc",
        "version": 1,
        "content": [
            {
                "type": "expand",
                "attrs": {"title": "⚠️ New vulnerable dependency introduced by this commit"},
                "content": [
                    {"type": "bulletList", "content": list_items},
                    {
                        "type": "paragraph",
                        "content": [
                            {"type": "text", "text": "Project: ", "marks": [{"type": "strong"}]},
                            {"type": "text", "text": f"{project}   "},
                            {"type": "text", "text": "Ref: ", "marks": [{"type": "strong"}]},
                            {"type": "text", "text": ref},
                        ],
                    },
                ],
            }
        ],
    }


def post_jira_comment(cfg: Config, ticket: str, adf_body: dict) -> None:
    url = f"{cfg.jira_url}/rest/api/3/issue/{ticket}/comment"
    payload = {"body": adf_body}
    resp = requests.post(
        url, json=payload,
        auth=(cfg.jira_user_email, cfg.jira_api_token),
        headers={"Content-Type": "application/json"},
    )
    if resp.status_code >= 300:
        log.error(f"Failed to post Jira comment on {ticket}: {resp.status_code} {resp.text}")
    else:
        log.info(f"Posted Jira comment on {ticket}")


def send_developer_email(cfg: Config, to_addr: str, project: str, ref: str, summary_markdown: str) -> None:
    if not cfg.smtp_host:
        log.warning("SMTP not configured yet; skipping developer email for this run.")
        return
    # Real bug caught 2026-08-31, then AGAIN on 2026-09-01 on a different
    # tag-triggered build: checking for a bare "@" anywhere in the string
    # wasn't strict enough — something in a tag-only push's author-email
    # lookup can produce a value that contains an "@" but still isn't a
    # real, well-formed single address, and still crashed smtplib the same
    # way. Using a real regex for the whole address is the honest, correct
    # fix this time, not another narrow patch for one specific bad value.
    email_pattern = r"^[^\s@]+@[^\s@]+\.[^\s@]+$"
    cleaned = (to_addr or "").strip()
    if not re.match(email_pattern, cleaned):
        log.warning(f"No valid developer email address available (got: {to_addr!r}); skipping email.")
        return
    msg = MIMEText(summary_markdown, "plain")
    msg["Subject"] = f"[Dependency-Track] Scan summary for {project} ({ref})"
    msg["From"] = cfg.smtp_from
    msg["To"] = cleaned

    # Real, additional safety net: even with correct validation above, an
    # unexpected SMTP-level failure (bad address the regex didn't catch,
    # relay rejecting for some other reason, etc.) should never again take
    # down the whole job — log it and move on, don't crash.
    try:
        with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=30) as server:
            if cfg.smtp_use_starttls:
                server.starttls()
            if cfg.smtp_user:
                server.login(cfg.smtp_user, cfg.smtp_password)
            server.send_message(msg)
        log.info(f"Sent scan summary email to {to_addr}")
    except smtplib.SMTPException as e:
        log.warning(f"Failed to send developer email to {to_addr!r}: {e}. Continuing without crashing the job.")


def main():
    cfg = Config.from_env(need_jira=True, need_smtp=True)
    dt = DTClient(cfg)

    project = os.environ.get("CI_PROJECT_NAME", "unknown-project")
    project_path = os.environ.get("CI_PROJECT_PATH", project)
    ref = os.environ.get("CI_COMMIT_REF_NAME", "unknown-ref")
    project_url = os.environ.get("CI_PROJECT_URL", "")
    commit_message = os.environ.get("CI_COMMIT_MESSAGE", "")
    author_email = get_commit_author_email()
    cache_dir = os.environ.get("CACHE_DIR", ".dtrack-cache")
    cache_path = os.path.join(cache_dir, f"{project}-{ref}-findings.json")

    # 1-2. Build, upload, wait
    bom_path = build_bom()
    if bom_path is None:
        # Legitimate skip (see build_bom's docstring/comment), not an
        # error — exit cleanly with a normal, successful status so this
        # doesn't show as a failed pipeline for something that isn't
        # actually broken.
        log.info(f"{project}:{ref} — nothing to scan, exiting cleanly.")
        return 0
    token = dt.upload_bom(project_name=project, project_version=ref, bom_path=bom_path)
    dt.wait_for_processing(token)

    project_uuid = dt.lookup_project(project, ref)
    current_findings = dt.get_findings(project_uuid) if project_uuid else []

    # 3. Diff against previous run
    previous = load_cache(cache_path)
    previous_keys = set(previous.keys())
    new_dependency, new_cve_existing = classify_new_findings(current_findings, previous_keys)
    save_cache(cache_path, current_findings)

    # 4. Jira nudge — only for newly-introduced vulnerable dependencies over threshold
    breaching = [f for f in new_dependency if DTClient.finding_cvss(f) > cfg.cvss_threshold]

    # Remediation covers ALL current findings (not just the breaching ones),
    # since a developer may want to fix anything flagged, not only what
    # crossed the nudge threshold. Grouped by library so one upgrade that
    # resolves several issues at once is shown as one line, not several.
    dep_lookup, direct_purls, real_direct_names = {}, set(), set()
    remediation_section = ""
    if current_findings and project_uuid:
        dep_lookup = build_dependency_lookup(dt, project_uuid)
        direct_purls = get_direct_purls(dt, project_uuid)
        # DT's own direct list only sees a multi-module project's immediate
        # submodule names, not what each submodule actually declares in its
        # own pom.xml. Reading the real files ourselves catches genuine
        # direct dependencies DT's shallow view misses.
        real_direct_names = get_real_direct_dependencies(cfg, project_path, ref)
        grouped = build_grouped_remediation(current_findings, project_url, ref, dep_lookup, direct_purls, real_direct_names)
        lines = ["", "Recommended remediation:"]
        for g in grouped:
            line = (
                f"- Upgrade {g['name']} to {g['fixed_version']}"
            )
            if g.get("breaking_change"):
                line += " (major version jump, likely breaking changes, review before applying)"
            line += (
                f" — resolves {g['issue_count']} known issue(s), "
                f"highest severity {g['worst_severity']} (CVSS {g['worst_cvss']}), {g['origin']}"
            )
            if g["file_link"]:
                line += f". Go to this link: {g['file_link']}"
            lines.append(line)
        remediation_section = "\n".join(lines)

    if breaching:
        if not cfg.jira_url:
            log.warning(f"Threshold breached ({len(breaching)} finding(s)) but Jira is not configured; skipping comment.")
        else:
            ticket = extract_ticket(commit_message)
            if ticket:
                adf_body = build_jira_comment_adf(breaching, project, ref, project_url, dep_lookup, direct_purls, real_direct_names)
                post_jira_comment(cfg, ticket, adf_body)
            else:
                log.warning("Threshold breached but no ticket reference found in commit message; skipping Jira comment.")

    if new_cve_existing:
        log.info(
            f"{len(new_cve_existing)} newly-disclosed CVE(s) on pre-existing dependencies — "
            "routed to portfolio digest, not the commit ticket."
        )

    # 5. Block the build if a newly-introduced dependency is strictly above
    # the block threshold (default 9.0). This is separate from the softer
    # cvss_threshold used for the Jira nudge above. Start by blocking only
    # the most severe cases,
    # then gradually lower this threshold over time. Applies to both
    # snapshot and release builds equally, since catching this late (only
    # at release time) defeats the purpose.
    blocking = [f for f in new_dependency if DTClient.finding_cvss(f) > cfg.block_threshold]
    if blocking:
        log.error(
            f"CRITICAL: {len(blocking)} newly-introduced dependency finding(s) "
            f"exceed the block threshold ({cfg.block_threshold}). Whether this "
            f"stops the pipeline depends on allow_failure in CI config:"
        )
        for f in blocking:
            comp = f.get("component", {})
            vuln = f.get("vulnerability", {})
            log.error(
                f"  - {comp.get('name')}@{comp.get('version')}: {vuln.get('vulnId')} "
                f"({vuln.get('severity')}, CVSS {DTClient.finding_cvss(f)})"
            )
        # Still send the developer email and Jira comment above before
        # failing, so the person has the same information either way.
        summary = format_findings_markdown(
            current_findings, f"Dependency-Track scan summary for {project}\nBranch: {ref}", cfg.block_threshold
        )
        summary += remediation_section
        send_developer_email(cfg, author_email, project, ref, summary)
        sys.exit(-1)

    # 6. If not blocked, never fail the build for anything below the
    # block threshold. (Per convention: errors exit -1, not 1. No other
    # sys.exit call in this script by design.)

    # 7. Email the developer only when there's something to report. A clean
    # "No findings" email on every build adds noise without value — skip it when
    # current_findings is empty, rather than sending an empty summary.
    if current_findings:
        summary = format_findings_markdown(
            current_findings, f"Dependency-Track scan summary for {project}\nBranch: {ref}", cfg.block_threshold
        )
        if new_dependency or new_cve_existing:
            summary += f"\n\nNew since last build: {len(new_dependency)} new dependency finding(s), " \
                        f"{len(new_cve_existing)} newly-disclosed CVE(s) on existing dependencies."
        summary += remediation_section
        send_developer_email(cfg, author_email, project, ref, summary)
    else:
        log.info(f"{project}:{ref} — no findings at all, skipping developer email.")

    log.info("Scan and notify complete.")


if __name__ == "__main__":
    sys.exit(main())
