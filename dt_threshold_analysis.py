#!/usr/bin/env python3
"""
dt_threshold_analysis.py

Monthly block-threshold review: count how many components
(directly and indirectly) would be affected by moving the block threshold
down, and identifies a candidate new value that would bring roughly 200
additional findings into the "would now block a build" category. The
security owner makes the final decision on the number to use; this script
only produces the current analysis to support that decision.

Reuses the same, already-proven data-gathering logic as
dt_generate_vuln_report.py, so this stays consistent with the real
portfolio report rather than re-implementing its own version of "what
counts as a finding."

Usage:
  python dt_threshold_analysis.py [--target-reduction 200] [--current-threshold 9.0]

Required env vars: DTRACK_URL, DTRACK_API_KEY, GITHUB_TOKEN
"""

import argparse
import sys

from dt_common import Config, DTClient, log
from dt_generate_vuln_report import resolve_branch, build_report_rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--current-threshold", type=float, default=9.0,
                         help="The real, currently-active block threshold (default 9.0)")
    parser.add_argument("--target-reduction", type=int, default=200,
                         help="How many additional findings we want the new threshold to newly catch (default 200)")
    args = parser.parse_args()

    cfg = Config.from_env()
    dt = DTClient(cfg)

    unique_names = sorted(set(p["name"] for p in dt.list_all_projects()))
    log.info(f"Found {len(unique_names)} unique project name(s). Gathering all real findings, this will take a while...")

    all_rows = []
    for name in unique_names:
        branch = resolve_branch(dt, name)
        all_rows.extend(build_report_rows(dt, name, branch))

    log.info(f"Gathered {len(all_rows)} real finding(s) across the whole portfolio.")

    # Only consider real, valid, numeric CVSS scores below the current
    # threshold — these are the ones NOT currently blocking a build, and
    # candidates for newly becoming blocking if we tighten the gate.
    below_current = [r for r in all_rows if isinstance(r.get("cvss_score"), (int, float)) and r["cvss_score"] < args.current_threshold]

    print(f"\nCurrent threshold: {args.current_threshold}")
    print(f"Findings currently AT or ABOVE {args.current_threshold} (already blocking): "
          f"{sum(1 for r in all_rows if isinstance(r.get('cvss_score'), (int, float)) and r['cvss_score'] >= args.current_threshold)}")
    print(f"Findings currently BELOW {args.current_threshold} (not yet blocking): {len(below_current)}")
    print()
    print("Candidate new thresholds (real, current data):")
    print(f"{'Threshold':>10} | {'Newly caught findings':>22} | {'Distinct components newly caught':>34}")

    # Check a real, sensible range of candidate thresholds, in 0.5 steps,
    # from just below the current threshold down to a reasonable floor.
    best_candidate = None
    best_diff = None
    step = args.current_threshold - 0.5
    while step >= 5.0:
        newly_caught = [r for r in below_current if r["cvss_score"] >= step]
        distinct_components = set((r["project"], r["component"]) for r in newly_caught)
        print(f"{step:>10} | {len(newly_caught):>22} | {len(distinct_components):>34}")

        diff = abs(len(newly_caught) - args.target_reduction)
        if best_diff is None or diff < best_diff:
            best_diff = diff
            best_candidate = step
        step -= 0.5

    print()
    print(f"Closest candidate to catching ~{args.target_reduction} additional findings: "
          f"threshold {best_candidate} (real, exact difference: {best_diff})")
    print()
    print("Note: this is analysis only. The security owner makes the final "
          "decision on which number to use.")


if __name__ == "__main__":
    sys.exit(main())
