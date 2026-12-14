"""
dt_common.py

Shared configuration loading and a thin Dependency-Track (DT) REST client used
by both dt_onboard_repos.py (bulk initial feed) and dt_scan_and_notify.py
(per-build CI feed + nudge).

All runtime configuration is read from environment variables. No credentials
or operational service endpoints are embedded in this repository. See the
configuration section at the bottom of this file for the expected variables.
"""

import os
import sys
import time
import json
import logging
import re
from dataclasses import dataclass
from typing import Optional

import requests

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("dt")


def _require_env(name: str) -> str:
    val = os.environ.get(name)
    if not val:
        log.error(f"Required environment variable {name} is not set.")
        sys.exit(-1)
    return val


@dataclass
class Config:
    dtrack_url: str
    dtrack_api_key: str
    cvss_threshold: float
    block_threshold: float
    jira_url: Optional[str] = None
    jira_api_token: Optional[str] = None
    jira_user_email: Optional[str] = None
    smtp_host: Optional[str] = None
    smtp_port: int = 587
    smtp_user: Optional[str] = None
    smtp_password: Optional[str] = None
    smtp_from: Optional[str] = None
    smtp_use_starttls: bool = True
    gitlab_url: Optional[str] = None
    gitlab_token: Optional[str] = None

    @classmethod
    def from_env(cls, need_jira: bool = False, need_smtp: bool = False, need_gitlab: bool = False):
        cfg = cls(
            dtrack_url=_require_env("DTRACK_URL").rstrip("/"),
            dtrack_api_key=_require_env("DTRACK_API_KEY"),
            cvss_threshold=float(os.environ.get("CVSS_THRESHOLD", "8.0")),
            block_threshold=float(os.environ.get("SECURITY_CVE_MAX_CVSS") or os.environ.get("BLOCK_THRESHOLD", "9.0")),
        )
        if need_jira:
            cfg.jira_url = _require_env("JIRA_URL").rstrip("/")
            cfg.jira_api_token = _require_env("JIRA_API_TOKEN")
            cfg.jira_user_email = _require_env("JIRA_USER_EMAIL")
        if need_smtp:
            cfg.smtp_host = _require_env("SMTP_HOST")
            cfg.smtp_port = int(os.environ.get("SMTP_PORT", "587"))
            cfg.smtp_user = os.environ.get("SMTP_USER")
            cfg.smtp_password = os.environ.get("SMTP_PASSWORD")
            cfg.smtp_from = os.environ.get("SMTP_FROM", "dependency-track@co-ventech.example")
            cfg.smtp_use_starttls = os.environ.get("SMTP_USE_STARTTLS", "true").lower() == "true"
        if need_gitlab:
            # Genuinely required for the bulk onboarding/branch-scan scripts,
            # which can't function at all without GitLab access — fail loud
            # and immediately there, that's the right behavior for a script
            # we run ourselves.
            cfg.gitlab_url = _require_env("GITLAB_URL").rstrip("/")
            cfg.gitlab_token = _require_env("GITLAB_TOKEN")
        else:
            # Always read optionally when not required. dt_scan_and_notify.py
            # uses this for one enhancement only (reading real submodule
            # pom.xml files for accurate direct-dependency detection), which
            # already degrades gracefully when unset (see
            # get_real_direct_dependencies). It must NEVER pass
            # need_gitlab=True — GitLab credentials are not necessarily
            # available as instance-wide CI/CD variables.
            cfg.gitlab_url = (os.environ.get("GITLAB_URL") or "").rstrip("/") or None
            cfg.gitlab_token = os.environ.get("GITLAB_TOKEN") or None
        return cfg


class DTClient:
    """Minimal Dependency-Track REST client covering only what these scripts need."""

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.session = requests.Session()
        self.session.headers.update({"X-Api-Key": cfg.dtrack_api_key})

    def upload_bom(self, project_name: str, project_version: str, bom_path: str) -> str:
        """Upload a CycloneDX BOM, auto-creating the project if it doesn't exist.
        Returns the processing token used to poll completion."""
        with open(bom_path, "rb") as f:
            files = {"bom": (os.path.basename(bom_path), f, "application/json")}
            data = {
                "autoCreate": "true",
                "projectName": project_name,
                "projectVersion": project_version,
            }
            resp = self.session.post(f"{self.cfg.dtrack_url}/api/v1/bom", data=data, files=files)
        resp.raise_for_status()
        token = resp.json().get("token")
        log.info(f"Uploaded BOM for {project_name}:{project_version} (token={token})")
        return token

    def wait_for_processing(self, token: str, timeout_s: int = 300, interval_s: int = 10) -> bool:
        """Poll DT until the async BOM analysis for `token` completes, or timeout."""
        elapsed = 0
        while elapsed < timeout_s:
            resp = self.session.get(f"{self.cfg.dtrack_url}/api/v1/bom/token/{token}")
            resp.raise_for_status()
            if not resp.json().get("processing", True):
                return True
            time.sleep(interval_s)
            elapsed += interval_s
        log.warning(f"Timed out after {timeout_s}s waiting for DT to process token {token}")
        return False

    def lookup_project(self, project_name: str, project_version: str) -> Optional[str]:
        resp = self.session.get(
            f"{self.cfg.dtrack_url}/api/v1/project/lookup",
            params={"name": project_name, "version": project_version},
        )
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        return resp.json().get("uuid")

    def get_findings(self, project_uuid: str) -> list:
        # suppressed=false excludes findings marked NOT_AFFECTED / FALSE_POSITIVE in DT,
        # so the build passes once a finding is properly reviewed and suppressed there.
        resp = self.session.get(f"{self.cfg.dtrack_url}/api/v1/finding/project/{project_uuid}", params={"suppressed": "false"})
        resp.raise_for_status()
        return resp.json()

    def get_project(self, project_uuid: str) -> dict:
        resp = self.session.get(f"{self.cfg.dtrack_url}/api/v1/project/{project_uuid}")
        resp.raise_for_status()
        return resp.json()

    def get_direct_dependencies(self, project_uuid: str) -> list:
        """Returns the project's top-level (pom.xml-declared) dependencies.
        Requires the BOM to have been built with includeDependencyGraph=true."""
        resp = self.session.get(
            f"{self.cfg.dtrack_url}/api/v1/dependencyGraph/project/{project_uuid}/directDependencies"
        )
        resp.raise_for_status()
        return resp.json()

    def get_component_dependencies(self, component_uuid: str) -> list:
        """Returns a single component's own direct dependencies — the
        project-level endpoint only returns one level, so this is called
        recursively per-node to walk further down the graph."""
        resp = self.session.get(
            f"{self.cfg.dtrack_url}/api/v1/dependencyGraph/component/{component_uuid}/directDependencies"
        )
        resp.raise_for_status()
        return resp.json()

    def list_all_projects(self) -> list:
        """Paginate through every project DT knows about (API caps at 100/page
        regardless of pageSize requested). Excludes inactive projects — DT's
        own API does not filter these out by default, so this must be done
        here, otherwise a project marked inactive/excluded in the DT UI
        would still show up in our own reports."""
        projects, page = [], 1
        while True:
            resp = self.session.get(
                f"{self.cfg.dtrack_url}/api/v1/project",
                params={"pageSize": 100, "pageNumber": page},
            )
            resp.raise_for_status()
            batch = resp.json()
            if not batch:
                break
            projects.extend(p for p in batch if p.get("active", True))
            page += 1
        return projects

    def list_excluded_projects(self) -> list:
        """The inverse of list_all_projects — returns only the projects
        currently marked inactive/excluded, for reporting on the exclusion
        list itself (DT does not track who excluded them or why)."""
        projects, page = [], 1
        while True:
            resp = self.session.get(
                f"{self.cfg.dtrack_url}/api/v1/project",
                params={"pageSize": 100, "pageNumber": page},
            )
            resp.raise_for_status()
            batch = resp.json()
            if not batch:
                break
            projects.extend(p for p in batch if not p.get("active", True))
            page += 1
        return projects


    @staticmethod
    def finding_cvss(finding: dict) -> float:
        vuln = finding.get("vulnerability", {})
        # Prefer a real numeric base score if this DT/API version provides one.
        numeric = vuln.get("cvssV3BaseScore") or vuln.get("cvssV2BaseScore")
        if numeric:
            return numeric
        # Fallback: this DT version only returns vector strings + a severity
        # label (no numeric base score field at all) — map severity to a
        # representative CVSS-equivalent value so threshold comparisons still
        # work as intended.
        severity_map = {
            "CRITICAL": 9.5,
            "HIGH": 8.0,
            "MEDIUM": 5.0,
            "LOW": 2.0,
            "UNASSIGNED": 0.0,
        }
        return severity_map.get(vuln.get("severity", "").upper(), 0.0)

    @staticmethod
    def finding_key(finding: dict) -> str:
        """Stable identity for a finding, used to diff build-over-build."""
        comp = finding.get("component", {})
        vuln = finding.get("vulnerability", {})
        return f"{comp.get('name')}@{comp.get('version')}::{vuln.get('vulnId')}"


def format_findings_markdown(findings: list, header: str, block_threshold: float = None) -> str:
    if not findings:
        return f"{header}\nNo findings."
    lines = [header, ""]
    for f in sorted(findings, key=DTClient.finding_cvss, reverse=True):
        comp = f.get("component", {})
        vuln = f.get("vulnerability", {})
        cvss = DTClient.finding_cvss(f)
        note = ""
        if block_threshold is not None and cvss > block_threshold:
            note = f", this will fail your build because you crossed the {block_threshold} threshold"
        lines.append(f"- {comp.get('name')}@{comp.get('version')} — {vuln.get('vulnId')} (CVSS {cvss}{note})")
    return "\n".join(lines)


def _is_breaking_change(current_version: str, fixed_version: str) -> bool:
    """Real, honest heuristic, not a guarantee: compares the leading
    (major) version number. A major version bump commonly signals real
    breaking API changes under normal semantic versioning practice, though
    not every project follows that convention strictly, so this is a
    signal worth flagging, not a certainty either way. This helps
    distinguish a small, safe bump from a large jump likely to need code
    changes.

    Deliberately stays quiet (no warning) when either version parses down
    to a single bare number with no real dot/dash structure at all — a
    library using date-based versions (e.g. org.json, 20230227) would
    otherwise always look like a huge "major version jump" just because
    the whole number changed, which isn't a meaningful signal the way a
    real major.minor.patch bump is (for example, org.json date-based
    versions should not be flagged as a breaking change)."""
    if not fixed_version or fixed_version.startswith("not available"):
        return False
    cur_key = _version_key(current_version)
    fixed_key = _version_key(fixed_version)
    if not cur_key or not fixed_key:
        return False
    if len(cur_key) < 2 or len(fixed_key) < 2:
        return False
    return cur_key[0] != fixed_key[0]


def build_remediation_detail(finding: dict, project_url: str, ref: str, dep_lookup: dict, direct_purls: set, real_direct_names: set = None, skip_names: set = None) -> dict:
    """For a single finding, work out the things a developer actually needs
    to act on it: the real recommended fix version, whether that jump is
    likely a breaking change, whether it's a direct dependency or
    introduced by something else (showing the FULL chain back, not just
    the immediate introducer), and a real link to the project's own
    pom.xml on this branch.

    real_direct_names, if provided, is the deeper, real "direct" set built
    by actually reading every submodule's own pom.xml (see
    get_real_direct_dependencies), used in addition to DT's own shallow
    direct_purls check, since DT's own field only sees a multi-module
    project's immediate submodule names, not what each submodule actually
    declares (for example, a dependency declared in a nested submodule may
    be missed by DT's shallow check). If either check says direct, it's direct.

    skip_names is passed straight through to build_full_introduction_chain,
    see that function's docstring for what it does and why.

    Shared by both the live Jira comment / email and (in principle) any
    future notification surface, so this only needs to be right in one
    place."""
    comp = finding.get("component", {})
    vuln = finding.get("vulnerability", {})
    purl = comp.get("purl", "")
    name = comp.get("name", "")
    current_version = comp.get("version", "")
    vuln_id = vuln.get("vulnId", "")

    if str(vuln_id).startswith("GHSA"):
        fixed_version = fetch_ghsa_fixed_version(vuln_id, name, current_version)
    else:
        fixed_version = "not available"

    breaking_change = _is_breaking_change(current_version, fixed_version)

    is_direct = purl in direct_purls or (real_direct_names is not None and name in real_direct_names)
    if is_direct:
        origin = "Direct"
    else:
        chain = build_full_introduction_chain(purl, dep_lookup, skip_names, direct_purls, real_direct_names)
        if chain:
            origin = f"introduced via {' -> '.join(chain)}, not listed directly"
        else:
            origin = "introducing dependency not available"

    file_link = f"{project_url}/-/blob/{ref}/pom.xml" if project_url else None

    return {
        "fixed_version": fixed_version,
        "origin": origin,
        "file_link": file_link,
        "breaking_change": breaking_change,
    }



# Real, verified groupIds known to release their artifacts as one
# coordinated set (same version across all their artifacts in normal use).
# Deliberately a small, explicit list, not a guess from naming patterns.
#
# Naming-pattern guessing was tried first and rejected: it correctly
# grouped Spring and Netty, but also wrongly grouped org.apache.commons
# artifacts together (commons-compress and commons-lang3 are genuinely
# separate, independently-released libraries that just happen to share a
# publisher umbrella), and wrongly split genuinely coordinated pairs with
# short names (okio/okio-jvm, poi-ooxml/poi-scratchpad). A real umbrella
# groupId like org.apache.commons or org.apache.poi hosts many unrelated
# projects, so groupId alone isn't a reliable signal either.
#
# Anything not on this list falls back to the original, safe, one-library-
# at-a-time behavior. Under-grouping just means less consolidated advice;
# over-grouping means recommending a version combination that was never
# actually released together, which is worse.
_COORDINATED_RELEASE_GROUPS = {
    "org.springframework",
    "io.netty",
    "com.fasterxml.jackson.core",
    "ch.qos.logback",
    "org.apache.poi",
    "com.squareup.okio",       # Square Okio (okio, okio-jvm)
    "org.apache.jackrabbit",   # Apache Jackrabbit (jackrabbit-core, jackrabbit-jcr-commons)
    # org.apache.xmlgraphics deliberately excluded: confirmed via real test
    # data (2026-08-26) to wrongly mix Apache FOP in with Apache Batik,
    # two genuinely separate, unrelated projects that happen to share this
    # groupId — same class of mistake as Apache Commons.
}


def _group_id_from_purl(purl: str) -> str:
    """Extract the Maven groupId from a purl like
    pkg:maven/org.springframework/spring-core@5.3.39?... -> org.springframework
    Falls back to an empty string if the purl isn't in the expected shape,
    which just means that finding won't be grouped into any family."""
    if not purl or not purl.startswith("pkg:maven/"):
        return ""
    rest = purl[len("pkg:maven/"):]
    parts = rest.split("/", 1)
    return parts[0] if len(parts) == 2 else ""


def build_grouped_remediation(findings: list, project_url: str, ref: str, dep_lookup: dict, direct_purls: set, real_direct_names: set = None) -> list:
    """Group findings by library name, with one exception: artifacts from a
    verified coordinated-release publisher (see _COORDINATED_RELEASE_GROUPS)
    are grouped by that real groupId instead, since those genuinely ship as
    one matching version across all their artifacts.

    Why this matters: recommending spring-core, spring-beans, spring-context
    and spring-expression at four different, independently-computed versions
    is a combination that was never actually released together, and would
    likely break the application if someone applied all four. Grouping
    those artifacts under one shared fix version avoids this.

    Grouping by groupId alone (without the verified list) was tried and
    reverted: it also wrongly combined unrelated libraries that just share
    a publisher umbrella (org.apache.commons hosts commons-compress and
    commons-lang3, two genuinely independent, separately-released
    projects) — see the allowlist comment above for the full reasoning.

    real_direct_names is passed straight through to build_remediation_detail,
    see that function's docstring for what it does.

    Returns a list of dicts, one per group, worst-severity first."""
    by_group = {}
    for f in findings:
        comp = f.get("component", {})
        name = comp.get("name", "unknown")
        group_id = _group_id_from_purl(comp.get("purl", ""))
        key = group_id if group_id in _COORDINATED_RELEASE_GROUPS else name
        by_group.setdefault(key, {}).setdefault(name, []).append(f)

    grouped = []
    for key, artifacts in by_group.items():
        all_findings_in_family = [f for findings_list in artifacts.values() for f in findings_list]
        worst = max(all_findings_in_family, key=DTClient.finding_cvss)
        detail = build_remediation_detail(worst, project_url, ref, dep_lookup, direct_purls, real_direct_names, skip_names=set(artifacts.keys()))

        fix_versions = []
        for f in all_findings_in_family:
            d = build_remediation_detail(f, project_url, ref, dep_lookup, direct_purls, real_direct_names)
            if d["fixed_version"] and not d["fixed_version"].startswith("not available"):
                fix_versions.append(d["fixed_version"])
        # Real bug caught 2026-08-26: this used to hardcode a bare "not
        # available" here, silently discarding the real, detailed reason
        # each individual build_remediation_detail call had already worked
        # out (e.g. "package name not found in this advisory's own data").
        # Reuse the "worst" finding's own detailed message instead, so the
        # real reason actually survives into the grouped output.
        best_fix = max(fix_versions, key=_version_key) if fix_versions else detail["fixed_version"]

        artifact_names = sorted(artifacts.keys())
        display_name = artifact_names[0] if len(artifact_names) == 1 else f"{key} ({', '.join(artifact_names)})"

        worst_current_version = worst.get("component", {}).get("version", "")
        breaking_change = _is_breaking_change(worst_current_version, best_fix)

        grouped.append({
            "name": display_name,
            "artifact_names": artifact_names,
            "fixed_version": best_fix,
            "issue_count": len(all_findings_in_family),
            "worst_severity": worst.get("vulnerability", {}).get("severity", "UNKNOWN"),
            "worst_cvss": DTClient.finding_cvss(worst),
            "origin": detail["origin"],
            "file_link": detail["file_link"],
            "breaking_change": breaking_change,
        })

    grouped.sort(key=lambda g: g["worst_cvss"], reverse=True)
    return grouped


# ---------------------------------------------------------------------------
# Expected environment variables (set as CI/CD variables, masked where
# appropriate):
#
#   DTRACK_URL          e.g. https://dtrack.co-ventech.example
#   DTRACK_API_KEY      Dependency-Track API key
#   CVSS_THRESHOLD      e.g. "8.0" (default if unset)
#   JIRA_URL            e.g. https://jira.co-ventech.example
#   JIRA_API_TOKEN      Jira API token for the service account
#   JIRA_USER_EMAIL     Jira service account email (used for basic auth pair)
#   SMTP_HOST / SMTP_PORT / SMTP_USER / SMTP_PASSWORD / SMTP_FROM
#   GITLAB_URL          e.g. https://gitlab.co-ventech.example
#   GITLAB_TOKEN        read_api scoped token for repo discovery
# ---------------------------------------------------------------------------

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN")
_ghsa_cache = {}


def _version_key(v: str):
    """Loose numeric sort key for Maven-style versions, good enough for
    comparing 'is this patched version newer than my current one'."""
    parts = re.split(r"[.\-]", v)
    key = []
    for p in parts:
        m = re.match(r"\d+", p)
        key.append(int(m.group()) if m else 0)
    return tuple(key)


def build_dependency_lookup(dt: DTClient, project_uuid: str) -> dict:
    """Walk the real dependency graph (requires includeDependencyGraph=true
    on the BOM) and build a purl -> immediate introducing dependency map.
    The project-level endpoint only returns one level of children, so each
    child is walked further via the component-level endpoint, recursively.

    Important: this attributes each vulnerable component to its DIRECT
    parent in the tree, not the top-level pom.xml dependency it eventually
    traces back to. Many top-level entries are just empty umbrella/parent
    modules with no real code or libraries of their own — naming those as
    the "introducer" is technically true but useless, since there's nothing
    to actually act on there. The immediate parent is far more likely to be
    a real module worth looking at.

    A shared cache avoids re-fetching components that appear in more than
    one branch of the tree (very common for widely-used libraries).

    Shared by both the periodic report and the live per-build notification,
    so a change here fixes both at once."""
    top_level = dt.get_direct_dependencies(project_uuid)
    lookup = {}
    fetch_cache = {}

    def get_children(uuid: str) -> list:
        if uuid in fetch_cache:
            return fetch_cache[uuid]
        try:
            children = dt.get_component_dependencies(uuid)
        except Exception:
            children = []
        fetch_cache[uuid] = children
        return children

    def walk(node: dict, parent_name: str, parent_purl: str, seen: set):
        purl = node.get("purl")
        uuid = node.get("uuid")
        name = node.get("name", "unknown")
        if not purl or purl in seen:
            return
        seen.add(purl)
        lookup[purl] = (parent_name, parent_purl)
        if uuid:
            for child in get_children(uuid):
                walk(child, name, purl, seen)

    for root in top_level:
        walk(root, root.get("name", "unknown"), root.get("purl", ""), set())

    return lookup


def build_full_introduction_chain(purl: str, dep_lookup: dict, skip_names: set = None, direct_purls: set = None, real_direct_names: set = None, max_depth: int = 15) -> list:
    """Walk the FULL chain of introducers back from a component, not just
    the immediate one. Following each parent can reveal several layers of
    indirect dependencies.

    skip_names: names to pass straight through without showing as a link
    in the displayed chain. Used when a group of related libraries (e.g.
    Spring) is being recommended together as one upgrade, and one member's
    own immediate introducer turns out to be ANOTHER member of that same
    group — showing that as "the cause" is misleading, it's not a separate,
    external thing, it's already part of the very same upgrade being
    recommended in the same breath (real bug caught 2026-08-24: spring-core
    showed "introduced via spring-context", but spring-context was itself
    one of the four Spring artifacts in that exact recommendation).

    direct_purls / real_direct_names: the same real "is this genuinely a
    direct dependency of the project" checks used elsewhere. The walk
    stops as soon as it reaches something that matches either — that's the
    real, recognizable, actionable stopping point. Without this, the walk
    just runs until the underlying graph data runs out, which can land on
    a meaningless internal node, such as a raw top-level submodule folder
    name from the project's own pom.xml, rather than a recognizable
    dependency a developer could act on.

    Returns a list of names, nearest introducer first, e.g.
    ["nimbus-jose-jwt", "oauth2-oidc-sdk"] for a component introduced by
    nimbus-jose-jwt, which was itself introduced by oauth2-oidc-sdk.

    An empty list means either the component is direct, the chain couldn't
    be traced further, or every real step happened to be a skipped name —
    callers should treat that the same as "nothing more specific to show".

    max_depth is a safety cap against an accidental cycle in the graph
    data; not expected to be hit in practice."""
    skip_names = skip_names or set()
    direct_purls = direct_purls or set()
    real_direct_names = real_direct_names or set()
    chain = []
    current_purl = purl
    seen_purls = {purl}
    for _ in range(max_depth):
        entry = dep_lookup.get(current_purl)
        if not entry:
            break
        parent_name, parent_purl = entry
        if not parent_name or parent_purl in seen_purls:
            break
        seen_purls.add(parent_purl)
        is_skipped = parent_name in skip_names
        if not is_skipped:
            chain.append(parent_name)
        # Only stop here if this step is actually shown. Stopping on a
        # skipped sibling that happens to also be technically "direct"
        # would silently produce an empty, uninformative chain (real bug
        # caught 2026-08-25: the Logback chain came back completely empty
        # this way, worse than showing nothing useful at all — a skipped
        # name should never be the reason the walk ends).
        is_real_direct = not is_skipped and (parent_purl in direct_purls or parent_name in real_direct_names)
        if is_real_direct:
            # Reached a genuine, real, directly-declared dependency of the
            # project — the actual, recognizable, actionable stopping
            # point. Continuing further would only walk into internal
            # graph artifacts (like the raw module folder name) that
            # mean nothing to a developer.
            break
        current_purl = parent_purl
    return chain


def is_direct_dependency(component_purl: str, direct_purls: set) -> str:
    """Fallback label when the full graph lookup has no entry for this
    component at all (e.g. includeDependencyGraph wasn't on for this
    particular scan)."""
    if component_purl in direct_purls:
        return "Direct"
    return "Transitive (introducing dependency not available)"


def get_direct_purls(dt: DTClient, project_uuid: str) -> set:
    project = dt.get_project(project_uuid)
    raw = project.get("directDependencies")
    if not raw:
        return set()
    try:
        deps = json.loads(raw)
        return {d.get("purl") for d in deps if d.get("purl")}
    except (ValueError, TypeError):
        return set()


def fetch_ghsa_fixed_version(ghsa_id: str, package_name: str, current_version: str) -> str:
    """Calls GitHub's real Advisories API directly (DT's own mirror does not
    carry the structured 'first_patched_version' field through). Picks the
    smallest patched version that is actually newer than what's currently
    in use, across whichever vulnerable_version_range applies.

    Shared between dt_scan_and_notify.py (live per-build notifications) and
    dt_generate_vuln_report.py (periodic report), so it only lives here once.

    Real bug caught 2026-09-04, during a full 333-project portfolio run: a
    failed request (rate-limited, network error, anything but a clean 200)
    was being treated identically to "the request succeeded and genuinely
    found no fix", and that wrong result was then CACHED — meaning one
    rate-limited request permanently poisoned every later lookup of that
    same advisory for the rest of the run, confirmed for real across
    protobuf-java showing the same wrong "not available" on five separate
    projects. Now retries a real failure a few times with backoff, and
    never caches anything but a genuinely successful response, so a later
    retry (even in a future run) can still correct itself."""
    if not GITHUB_TOKEN:
        return "not available (GITHUB_TOKEN not set)"
    if ghsa_id in _ghsa_cache:
        data = _ghsa_cache[ghsa_id]
    else:
        data = None
        for attempt in range(3):
            try:
                resp = requests.get(
                    f"https://api.github.com/advisories/{ghsa_id}",
                    headers={"Authorization": f"token {GITHUB_TOKEN}"},
                    timeout=15,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    break
                if resp.status_code in (403, 429):
                    # Real rate-limit response — worth a real, short wait
                    # and retry, not an instant, final failure.
                    time.sleep(2 ** attempt)
                    continue
                # Any other real, non-200 status (e.g. a genuine 404 for a
                # since-withdrawn advisory) — not worth retrying.
                break
            except requests.RequestException:
                time.sleep(2 ** attempt)
        if data is not None:
            _ghsa_cache[ghsa_id] = data
        else:
            # Deliberately NOT cached — a real failure here should never
            # poison a later, genuinely successful lookup of this same ID.
            return "not available (GitHub API request failed after retries; try again later)"

    if not data:
        return "not available"

    candidates = []
    package_matched_in_advisory = False
    for v in data.get("vulnerabilities", []):
        pkg = v.get("package", {})
        pkg_name = pkg.get("name", "")
        # GitHub formats this as "groupId:artifactId" for Maven. Compare
        # against just the artifact part, exactly — not a substring check
        # (which wrongly matched commons-lang against commons-lang3, netty
        # against netty-handler, etc.) and not the full prefixed string
        # (which would never match at all, since we only ever have the
        # plain artifact name on our side, never the groupId).
        pkg_artifact = pkg_name.split(":")[-1] if ":" in pkg_name else pkg_name
        if package_name.lower() != pkg_artifact.lower():
            continue
        package_matched_in_advisory = True
        fixed = v.get("first_patched_version")
        if fixed:
            candidates.append(fixed)

    if not candidates:
        # "not available" can cover several genuinely different
        # situations a developer needs to handle differently (no fix in
        # this major line but a newer major exists e.g. netty 3 -> 4, a
        # renamed successor artifact e.g. velocity -> velocity-engine-core,
        # or a genuinely abandoned library e.g. json-lib). We can't
        # reliably tell those three apart from this one advisory's data
        # alone — that would need checking other, separate advisories and
        # knowing about renames, which is real, future work. What we CAN
        # honestly say right now: whether GitHub's own advisory data even
        # recognizes this exact package name as affected, or whether the
        # name genuinely didn't match anything in the advisory at all
        # (worth flagging differently, since that's a real, separate kind
        # of uncertainty, not just "no fix exists yet").
        if package_matched_in_advisory:
            return "not available (no fix listed for this version line in this advisory; check if a newer major version or a renamed successor exists)"
        return "not available (package name not found in this advisory's own data)"

    try:
        cur_key = _version_key(current_version)
        newer = [c for c in candidates if _version_key(c) > cur_key]
        return min(newer, key=_version_key) if newer else min(candidates, key=_version_key)
    except Exception:
        return candidates[0]


# ---------------------------------------------------------------------------
# Multi-module "direct" dependency detection
#
# A direct dependency is a library included in a submodule pom.xml.
# Indirect means all other dependencies.
#
# DT's own "directDependencies" field only reports a project's immediate
# children in the aggregate BOM — for a multi-module project, those are
# just the names of its submodules, not what each submodule declares in its
# own pom.xml. A dependency declared in a nested submodule can therefore be
# incorrectly classified as indirect by the shallow check.
#
# To determine direct dependencies, read the pom.xml files recursively,
# find every submodule, and collect each dependency they declare directly.
# ---------------------------------------------------------------------------

_MAVEN_NS = "{http://maven.apache.org/POM/4.0.0}"


def _fetch_gitlab_file(cfg: "Config", project_path: str, file_path: str, ref: str) -> Optional[str]:
    """Fetch a single file's raw text content from GitLab via the API.
    Returns None if the file doesn't exist or can't be fetched — callers
    should treat that as "nothing to add here", not a fatal error, since a
    missing or unreadable file shouldn't block the whole scan."""
    import urllib.parse
    encoded_project = urllib.parse.quote(project_path, safe="")
    encoded_file = urllib.parse.quote(file_path, safe="")
    url = f"{cfg.gitlab_url}/api/v4/projects/{encoded_project}/repository/files/{encoded_file}/raw"
    try:
        resp = requests.get(url, headers={"PRIVATE-TOKEN": cfg.gitlab_token}, params={"ref": ref}, timeout=15)
        if resp.status_code == 200:
            return resp.text
    except requests.RequestException:
        pass
    return None


def _parse_pom_modules(pom_text: str) -> list:
    """Return the relative paths listed in a pom.xml's <modules> block, if
    any. An empty list means this pom has no submodules (it's a leaf, or
    isn't a real aggregator)."""
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(pom_text)
    except ET.ParseError:
        return []
    modules_el = root.find(f"{_MAVEN_NS}modules")
    if modules_el is None:
        return []
    return [m.text.strip() for m in modules_el.findall(f"{_MAVEN_NS}module") if m.text]


def _parse_pom_direct_dependencies(pom_text: str) -> set:
    """Return the set of (groupId, artifactId) pairs this pom.xml directly
    declares in its own <dependencies> block. Deliberately only looks at
    <dependencies>, not <dependencyManagement> — the latter sets defaults
    for children but doesn't, on its own, mean this pom actually uses that
    dependency."""
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(pom_text)
    except ET.ParseError:
        return set()
    deps_el = root.find(f"{_MAVEN_NS}dependencies")
    if deps_el is None:
        return set()
    result = set()
    for dep in deps_el.findall(f"{_MAVEN_NS}dependency"):
        group_id = dep.find(f"{_MAVEN_NS}groupId")
        artifact_id = dep.find(f"{_MAVEN_NS}artifactId")
        if group_id is not None and artifact_id is not None and artifact_id.text:
            result.add((group_id.text.strip() if group_id.text else "", artifact_id.text.strip()))
    return result


def get_real_direct_dependencies(cfg: "Config", project_path: str, ref: str, max_modules: int = 200) -> set:
    """Walk a project's real pom.xml files (root, plus every real submodule,
    recursively) and return the true set of directly-declared dependencies
    across all of them combined, as artifact-name strings (matching the
    plain names DT reports, since groupId isn't always available on the DT
    side to compare against).

    This is a real network operation, one GitLab API call per pom.xml file
    found, so it's naturally slower on large multi-module projects. The
    max_modules cap is a safety limit against a runaway or malformed
    <modules> structure, not expected to be hit in practice.

    Returns an empty set (not an error) if the root pom.xml can't be
    fetched at all, e.g. GitLab access isn't configured for this run. That
    just means callers fall back to DT's own (shallower) direct list."""
    if not cfg.gitlab_url or not cfg.gitlab_token:
        return set()

    direct_artifacts = set()
    seen_paths = set()
    to_visit = [""]  # "" = root pom.xml at the repo root

    while to_visit and len(seen_paths) < max_modules:
        module_dir = to_visit.pop(0)
        if module_dir in seen_paths:
            continue
        seen_paths.add(module_dir)

        pom_path = f"{module_dir}/pom.xml".lstrip("/")
        pom_text = _fetch_gitlab_file(cfg, project_path, pom_path, ref)
        if not pom_text:
            continue

        for group_id, artifact_id in _parse_pom_direct_dependencies(pom_text):
            direct_artifacts.add(artifact_id)

        for sub_module in _parse_pom_modules(pom_text):
            sub_path = f"{module_dir}/{sub_module}".lstrip("/")
            if sub_path not in seen_paths:
                to_visit.append(sub_path)

    return direct_artifacts
