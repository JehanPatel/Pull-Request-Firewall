#!/usr/bin/env python3
"""triage_pr_firewall.py

Stateless PR triage "firewall" for GitHub Pull Requests.

Designed to run inside a GitHub Actions workflow on `pull_request` events:
- opened
- synchronize

It fetches the PR diff (prefer GitHub REST API; fallback to local git diff if configured)
then performs in-memory analysis to produce a JSON output and posts a Markdown
comment back to the PR.

No databases; all analysis is done in-memory per run.

Upgrade path:
- This version includes optional OSV (Open Source Vulnerabilities) queries
  to upgrade from offline heuristics to real-time vulnerability intelligence.

WIRING (GitHub Actions):
- Ensure `GITHUB_TOKEN` is available in the job environment
- Run this script with no arguments; it reads event payload from GitHub Actions env.

Example workflow step:
  - uses: actions/checkout@v4
  - name: PR Firewall triage
    env:
      GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
    run: python triage_pr_firewall.py

Local testing:
  python triage_pr_firewall.py --diff-file /path/to/pr.diff --dry-run

Exit codes:
- 0: success (comment posted or skipped)
- 1: unrecoverable errors
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


DEFAULT_COMMENT_TAG = ""

# -----------------------------
# Risk categorization (heuristics)
# -----------------------------

CORE_PATH_PATTERNS = [
    r"(^|/)middleware(/|$)",
    r"auth",
    r"authentication",
    r"passport",
    r"jwt",
    r"session",
    r"oauth",
    r"payments?",
    r"stripe",
    r"braintree",
    r"webhook(s)?",
    r"crypto|encryption|cipher",
    r"database|db/|schema|migrations?",
    r"prisma",
    r"typeorm",
    r"sequelize",
    r"knex",
    r"orm",
    r"secret(s)?/",
    r"key(s)?/",
    r"kms",
    r"aws[-_]?kms",
    r"gcp[-_]?kms",
    r"vault",
    r"kerberos",
    r"password",
    r"hash",
]

CORE_FILENAMES = {
    "server.js",
    "server.ts",
    "index.js",
    "index.ts",
    "app.js",
    "app.ts",
    "auth.js",
    "auth.ts",
    "middleware.js",
    "middleware.ts",
    "security.js",
    "security.ts",
    "crypto.js",
    "crypto.ts",
    "encryption.js",
    "encryption.ts",
    "db.js",
    "db.ts",
    "database.js",
    "database.ts",
    "schema.sql",
    "schema.prisma",
    "schema.ts",
    "schema.js",
    "migrations",
}

STATIC_EXTENSIONS = {
    ".css",
    ".scss",
    ".sass",
    ".less",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".webp",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".eot",
    ".html",
    ".htm",
    ".txt",
    ".md",
    ".json",
    ".lockb",
}


# -----------------------------
# Dependency detection
# -----------------------------

TYPOQUAT_PREFIXES = [
    "githib",
    "ghithub",
    "facebok",
    "gooogle",
    "micros0ft",
    "microsoftt",
]

TYPOQUAT_COMMON_SUBSTITUTIONS = [
    ("rn", "m"),
    ("cl", "d"),
    ("0", "o"),
    ("1", "l"),
    ("5", "s"),
]

# Offline fallback (only if OSV is unavailable or disabled)
KNOWN_HIGH_RISK_MODULES = {
    "left-pad",
    "event-stream",
    "coa",
    "hoek",
    "request",
    "moment",
    "lodash",
}


@dataclass
class DepAlert:
    name: str
    reason: str


def file_category(path: str) -> str:
    lower = path.lower()
    base = os.path.basename(lower)

    if lower.endswith("/package.json") or lower.endswith("/package-lock.json"):
        return "CORE_SYSTEM"
    if lower.endswith("/requirements.txt") or lower.endswith("/requirements-dev.txt"):
        return "CORE_SYSTEM"
    if lower.endswith("/pyproject.toml"):
        return "CORE_SYSTEM"
    if lower.endswith("/cargo.toml") or lower.endswith("/Cargo.toml"):
        return "CORE_SYSTEM"

    if base in CORE_FILENAMES:
        return "CORE_SYSTEM"

    for patt in CORE_PATH_PATTERNS:
        if re.search(patt, lower):
            return "CORE_SYSTEM"

    ext = os.path.splitext(lower)[1]
    if ext in STATIC_EXTENSIONS:
        return "STATIC_ASSETS"

    return "APPLICATION_LOGIC"


def parse_unified_diff(diff_text: str) -> List[Dict[str, Any]]:
    """Parse unified diff into per-file hunks."""
    files: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None

    diff_re = re.compile(r"^diff --git a/(.*) b/(.*)$")

    for line in diff_text.splitlines():
        m = diff_re.match(line)
        if m:
            if current:
                files.append(current)
            path = m.group(2)
            current = {"path": path, "additions": 0, "deletions": 0, "lines": []}
            continue

        if current is None:
            continue

        if line.startswith("+++") or line.startswith("---"):
            continue

        if line.startswith("+"):
            current["additions"] += 1
            current["lines"].append(line)
        elif line.startswith("-"):
            current["deletions"] += 1
            current["lines"].append(line)
        else:
            current["lines"].append(line)

    if current:
        files.append(current)

    return files


def parse_dependency_changes(files: List[Dict[str, Any]]) -> Tuple[List[str], List[DepAlert]]:
    added_modules: List[str] = []
    alerts: List[DepAlert] = []

    import_re = re.compile(r"^\+\s*(?:import\s+[^;]*?from\s+)?['\"](@?[^'\"]+)['\"]")
    require_re = re.compile(r"^\+\s*require\(\s*['\"](@?[^'\"]+)['\"]\s*\)")
    py_import_re = re.compile(r"^\+\s*(?:import\s+|from\s+)([a-zA-Z_][\w\-]*)")

    def normalize_module_name(name: str) -> str:
        return name.strip()

    def looks_like_typosquat(module: str) -> Optional[str]:
        m = module.lower()
        for p in TYPOQUAT_PREFIXES:
            if m.startswith(p):
                return f"typosquatting heuristic matched prefix '{p}'"
        for a, b in TYPOQUAT_COMMON_SUBSTITUTIONS:
            if a in m or b in m:
                return f"typosquatting heuristic matched pattern '{a}/{b}'"
        return None

    def offline_flag(module: str) -> Optional[str]:
        m = module.lower()
        if m in KNOWN_HIGH_RISK_MODULES:
            return "listed in KNOWN_HIGH_RISK_MODULES (offline heuristic)"
        ts = looks_like_typosquat(m)
        if ts:
            return ts
        if m.endswith("-dev") or "test" in m:
            return None
        return None

    for f in files:
        path_lower = f["path"].lower()
        cat = file_category(f["path"])

        added_lines = [ln for ln in f["lines"] if ln.startswith("+") and not ln.startswith("+++")]

        for ln in added_lines:
            m = import_re.match(ln)
            if m:
                mod = normalize_module_name(m.group(1))
                if mod and not mod.startswith("./") and not mod.startswith("../"):
                    added_modules.append(mod)
                    reason = offline_flag(mod)
                    if reason:
                        alerts.append(DepAlert(name=mod, reason=reason))
                continue

            m = require_re.match(ln)
            if m:
                mod = normalize_module_name(m.group(1))
                if mod and not mod.startswith("./") and not mod.startswith("../"):
                    added_modules.append(mod)
                    reason = offline_flag(mod)
                    if reason:
                        alerts.append(DepAlert(name=mod, reason=reason))
                continue

            m = py_import_re.match(ln)
            if m:
                mod = normalize_module_name(m.group(1))
                if mod and mod not in {"typing", "os", "sys", "json"}:
                    added_modules.append(mod)
                    reason = offline_flag(mod)
                    if reason:
                        alerts.append(DepAlert(name=mod, reason=reason))
                continue

            if path_lower.endswith("package.json"):
                m = re.match(r"^\+\s*\"(@?[^\"\s]+)\"\s*:\s*\"", ln)
                if m:
                    mod = normalize_module_name(m.group(1))
                    added_modules.append(mod)
                    reason = offline_flag(mod)
                    if reason:
                        alerts.append(DepAlert(name=mod, reason=reason))

        if (
            path_lower.endswith("package-lock.json")
            or path_lower.endswith("requirements.txt")
            or path_lower.endswith("pyproject.toml")
        ):
            if f["additions"] > 0 or f["deletions"] > 0:
                if cat != "STATIC_ASSETS":
                    alerts.append(
                        DepAlert(
                            name=os.path.basename(f["path"]),
                            reason=(
                                "dependency manifest/lockfile changed "
                                f"(filesize delta additions={f['additions']} deletions={f['deletions']})"
                            ),
                        )
                    )

    seen = set()
    uniq_modules: List[str] = []
    for m in added_modules:
        if m not in seen:
            seen.add(m)
            uniq_modules.append(m)

    al_seen = set()
    uniq_alerts: List[DepAlert] = []
    for a in alerts:
        k = (a.name.lower(), a.reason)
        if k in al_seen:
            continue
        al_seen.add(k)
        uniq_alerts.append(a)

    return uniq_modules, uniq_alerts


def compute_complexity_slop_metrics(files: List[Dict[str, Any]]) -> Dict[str, Any]:
    total_add = sum(f["additions"] for f in files)
    total_del = sum(f["deletions"] for f in files)
    total_changed = total_add + total_del

    add_del_ratio = (total_add / (total_del + 1))

    line_counts: Dict[str, int] = {}
    for f in files:
        for ln in f["lines"]:
            if ln.startswith(("+++", "---")):
                continue
            norm = re.sub(r"\s+", " ", ln.strip())
            if not norm:
                continue
            line_counts[norm] = line_counts.get(norm, 0) + 1

    repeated = [cnt for cnt in line_counts.values() if cnt >= 8]
    repeated_factor = max(repeated) if repeated else 0

    complex_fn_markers = re.compile(
        r"(function\s+\w+\s*\(|def\s+\w+\s*\(|=>\s*\{|{\s*$|\basync\s+function\b)"
    )
    commentless_complex = 0

    for f in files:
        path = f["path"].lower()
        if not (path.endswith(".js") or path.endswith(".ts") or path.endswith(".py") or path.endswith(".tsx")):
            continue

        added_lines = [ln[1:] for ln in f["lines"] if ln.startswith("+") and not ln.startswith("+++")]
        if not added_lines:
            continue

        text = "\n".join(added_lines)
        markers = list(complex_fn_markers.finditer(text))
        if not markers:
            continue

        if "//" not in text and "#" not in text and len(markers) >= 2:
            commentless_complex += 1

    return {
        "totalAdditions": total_add,
        "totalDeletions": total_del,
        "totalChangedLinesApprox": total_changed,
        "addDelRatio": add_del_ratio,
        "repeatedBoilerplateMaxCount": repeated_factor,
        "commentlessComplexFunctionBlocks": commentless_complex,
    }


def compute_risk_score(
    files: List[Dict[str, Any]],
    dependency_modules: List[str],
    dep_alerts: List[DepAlert],
) -> int:
    core_hits = 0
    app_hits = 0
    static_hits = 0
    for f in files:
        cat = file_category(f["path"])
        if cat == "CORE_SYSTEM":
            core_hits += 1
        elif cat == "STATIC_ASSETS":
            static_hits += 1
        else:
            app_hits += 1

    metrics = compute_complexity_slop_metrics(files)

    dep_shift = len(dependency_modules)
    dep_alert_weight = len(dep_alerts)

    score = 0
    score += core_hits * 18
    score += app_hits * 8
    score -= static_hits * 2

    score += min(30, metrics["totalChangedLinesApprox"] / 10)
    score += min(25, dep_shift * 5)
    score += min(30, dep_alert_weight * 10)

    score += min(15, metrics["repeatedBoilerplateMaxCount"] * 2)
    score += min(15, metrics["commentlessComplexFunctionBlocks"] * 7)

    score = int(max(0, min(100, score)))

    if dep_alert_weight >= 1 and score < 40:
        score = 40

    return score


def risk_tier(score: int) -> str:
    if score <= 15:
        return "LOW"
    if score <= 50:
        return "REVIEW"
    return "HIGH"


def tier_banner(score: int) -> str:
    tier = risk_tier(score)
    if tier == "LOW":
        return "🟢 **Low Impact**"
    if tier == "REVIEW":
        return "🟡 **Review Required**"
    return "🔴 **High Risk / Dependency Shift**"


def build_modified_paths_payload(files: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for f in files:
        out.append(
            {
                "path": f["path"],
                "category": file_category(f["path"]),
                "additions": f["additions"],
                "deletions": f["deletions"],
            }
        )

    order = {"CORE_SYSTEM": 0, "APPLICATION_LOGIC": 1, "STATIC_ASSETS": 2}
    out.sort(key=lambda x: (order.get(x["category"], 9), x["path"]))
    return out


def make_comment_markdown(
    repo_full: str,
    pr_number: int,
    risk_score: int,
    files: List[Dict[str, Any]],
    dependency_modules: List[str],
    dep_alerts: List[DepAlert],
    metrics: Dict[str, Any],
) -> str:
    banner = tier_banner(risk_score)

    grouped: Dict[str, List[Dict[str, Any]]] = {
        "CORE_SYSTEM": [],
        "APPLICATION_LOGIC": [],
        "STATIC_ASSETS": [],
    }
    for item in build_modified_paths_payload(files):
        grouped[item["category"]].append(item)

    def render_group(cat: str) -> str:
        items = grouped.get(cat, [])
        if not items:
            return ""
        lines = [f"- **{cat}** ({len(items)})"]
        for it in items[:50]:
            lines.append(f"  - `{it['path']}` (+{it['additions']}/-{it['deletions']})")
        if len(items) > 50:
            lines.append(f"  - … and {len(items)-50} more")
        return "\n".join(lines)

    deps_lines: List[str] = []
    if dependency_modules:
        deps_lines.append("### Introduced / referenced dependencies")
        deps_lines.append(
            "- "
            + ", ".join([f"`{m}`" for m in dependency_modules[:40]])
            + ("" if len(dependency_modules) <= 40 else f", …(+{len(dependency_modules)-40})")
        )
    else:
        deps_lines.append("### Introduced / referenced dependencies\n- None detected in diff heuristics")

    alert_lines: List[str] = []
    if dep_alerts:
        alert_lines.append("### Supply-chain / dependency alerts")
        for a in dep_alerts[:50]:
            alert_lines.append(f"- `{a.name}`: {a.reason}")
        if len(dep_alerts) > 50:
            alert_lines.append(f"- … and {len(dep_alerts)-50} more")
    else:
        alert_lines.append("### Supply-chain / dependency alerts\n- None triggered by offline/OSV heuristics")

    slop = (
        f"**Size:** +{metrics['totalAdditions']} / -{metrics['totalDeletions']} "
        f"(approx {metrics['totalChangedLinesApprox']} lines)\n"
        f"**Slop signals:** boilerplateRepeatedMax={metrics['repeatedBoilerplateMaxCount']}, "
        f"commentlessComplexBlocks={metrics['commentlessComplexFunctionBlocks']}, "
        f"addDelRatio={metrics['addDelRatio']:.2f}"
    )

    payload_json = {
        "riskScore": risk_score,
        "modifiedPaths": build_modified_paths_payload(files),
        "dependencyAlerts": [a.__dict__ for a in dep_alerts],
    }

    json_block = "```json\n" + json.dumps(payload_json, indent=2) + "\n```"

    return (
        f"{DEFAULT_COMMENT_TAG}\n"
        f"## PR Firewall — `{repo_full}`#{pr_number}\n\n"
        f"**Status:** {banner}\n\n"
        f"### PR Impact Topology\n"
        f"{render_group('CORE_SYSTEM')}\n"
        f"{render_group('APPLICATION_LOGIC')}\n"
        f"{render_group('STATIC_ASSETS')}\n\n"
        f"### Quick metrics\n- {slop.replace('\\n', '\\n- ')}\n\n"
        f"{deps_lines[0]}\n{deps_lines[1] if len(deps_lines) > 1 else ''}\n\n"
        + ("\n".join(alert_lines) + "\n\n")
        + "### Normalized analysis (machine-readable)\n"
        + json_block
    )


# -----------------------------
# GitHub API helpers
# -----------------------------

def github_api_request(
    url: str,
    token: str,
    method: str = "GET",
    body: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, bytes]:
    hdrs = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "pr-firewall",
    }
    if headers:
        hdrs.update(headers)

    req = urllib.request.Request(url, data=body, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        data = e.read() if hasattr(e, "read") else b""
        return e.code, data


def get_pr_number() -> int:
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if event_path and os.path.exists(event_path):
        with open(event_path, "r", encoding="utf-8") as f:
            payload = json.load(f)
            if "pull_request" in payload and "number" in payload["pull_request"]:
                return int(payload["pull_request"]["number"])

    pr = os.environ.get("GITHUB_REF")
    if pr and pr.startswith("refs/pull/"):
        return int(pr.split("/")[2])

    raise RuntimeError("Could not determine PR number. Ensure GITHUB_EVENT_PATH is available.")


def get_repo_full_name() -> str:
    v = os.environ.get("GITHUB_REPOSITORY")
    if v:
        return v
    return os.environ.get("REPO_FULL_NAME") or "unknown/repo"


def get_pr_diff_from_api(owner: str, repo: str, pr_number: int, token: str) -> str:
    # ─── READ LOCALLY FIRST ───
    # Pull diff/patch payload metadata keys directly from context runner payload config file
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    diff_url = None
    patch_url = None

    if event_path and os.path.exists(event_path):
        try:
            with open(event_path, "r", encoding="utf-8") as f:
                event_data = json.load(f)
                pr_data = event_data.get("pull_request", {})
                diff_url = pr_data.get("diff_url")
                patch_url = pr_data.get("patch_url")
        except Exception as e:
            print(f"Note: Could not parse local event file for URLs: {e}")

    # ─── FALLBACK: HIT REST API MANUALLY IF LOCAL RETRIEVAL EMPTY ───
    if not diff_url:
        pr_url = f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_number}"
        status, data = github_api_request(pr_url, token=token)
        if status >= 300:
            raise RuntimeError(f"GitHub API fetch PR failed: status={status} body={data[:500]!r}")

        payload = json.loads(data.decode("utf-8"))
        diff_url = payload.get("diff_url")
        patch_url = payload.get("patch_url")

    # ─── EXECUTE STREAM DOWNLOAD ───
    if diff_url:
        status2, data2 = github_api_request(
            diff_url,
            token=token,
            headers={"Accept": "application/vnd.github.v3.diff"},
        )
        if status2 < 300 and data2:
            return data2.decode("utf-8", errors="replace")

    if patch_url:
        status3, data3 = github_api_request(patch_url, token=token)
        if status3 < 300 and data3:
            return data3.decode("utf-8", errors="replace")

    raise RuntimeError("GitHub PR payload lacked diff/patch URLs.")


def get_local_git_diff() -> str:
    try:
        status = subprocess.run(["git", "diff", "--patch"], capture_output=True, text=True, check=False)
        if status.stdout.strip():
            return status.stdout
    except Exception:
        pass
    raise RuntimeError("Could not compute local git diff. Check out repository with history.")


def find_existing_comment_url(repo_full: str, pr_number: int, token: str) -> Optional[str]:
    owner, repo = repo_full.split("/", 1)
    url = f"https://api.github.com/repos/{owner}/{repo}/issues/{pr_number}/comments?per_page=100"
    status, data = github_api_request(url, token=token)
    if status >= 300:
        return None

    payload = json.loads(data.decode("utf-8"))
    for c in payload:
        body = c.get("body") or ""
        if DEFAULT_COMMENT_TAG in body:
            return f"https://api.github.com/repos/{owner}/{repo}/issues/comments/{c.get('id')}"

    return None


def post_or_update_comment(repo_full: str, pr_number: int, token: str, markdown: str) -> None:
    existing_url = find_existing_comment_url(repo_full, pr_number, token)

    if existing_url:
        body = json.dumps({"body": markdown}).encode("utf-8")
        status, _ = github_api_request(
            existing_url,
            token=token,
            method="PATCH",
            body=body,
            headers={"Content-Type": "application/json"},
        )
        if status >= 300:
            raise RuntimeError(f"Failed to update existing comment: status={status}")
        return

    owner, repo = repo_full.split("/", 1)
    url = f"https://api.github.com/repos/{owner}/{repo}/issues/{pr_number}/comments"
    body = json.dumps({"body": markdown}).encode("utf-8")
    status, _ = github_api_request(
        url,
        token=token,
        method="POST",
        body=body,
        headers={"Content-Type": "application/json"},
    )
    if status >= 300:
        raise RuntimeError(f"Failed to post comment: status={status}")


# -----------------------------
# OSV integration
# -----------------------------

def osv_query(package_name: str, package_version: Optional[str] = None) -> List[Dict[str, Any]]:
    url = "https://api.osv.dev/v1/query"

    query: Dict[str, Any] = {
        "package": {"name": package_name},
    }
    if package_version:
        query["version"] = {"type": "ECOSYSTEM", "value": package_version}

    body = json.dumps(query).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "pr-firewall-osv"},
    )

    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = resp.read()
    except Exception:
        return []

    try:
        payload = json.loads(data.decode("utf-8"))
    except Exception:
        return []

    vulns = payload.get("vulns") or []
    return vulns


def try_osv_enrichment(dependency_modules: List[str], osv_enabled: bool) -> List[DepAlert]:
    if not osv_enabled:
        return []

    alerts: List[DepAlert] = []

    for mod in dependency_modules:
        vulns = osv_query(mod, None)
        if not vulns:
            continue

        for v in vulns[:5]:
            vuln_id = v.get("id") or "unknown"
            summary = (v.get("summary") or "").strip().replace("\n", " ")
            reason = f"OSV: {vuln_id}" + (f" — {summary[:160]}" if summary else "")
            alerts.append(DepAlert(name=mod, reason=reason))

    return alerts


# -----------------------------
# Main Execution Loop
# -----------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description="PR Firewall triage")
    parser.add_argument("--diff-file", help="Use a local diff file instead of fetching PR diff")
    parser.add_argument("--dry-run", action="store_true", help="Compute analysis but do not post comment")
    parser.add_argument("--no-local-git-fallback", action="store_true")
    parser.add_argument(
        "--no-osv",
        action="store_true",
        help="Disable OSV enrichment",
    )
    args = parser.parse_args()

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    repo_full = get_repo_full_name()

    osv_enabled = not args.no_osv and os.environ.get("OSV_ENABLED", "true").lower() not in {"0", "false", "no"}

    pr_number = 0
    try:
        pr_number = get_pr_number()
    except Exception:
        pr_number = int(os.environ.get("PR_NUMBER", "0"))

    if args.diff-file:
        with open(args.diff_file, "r", encoding="utf-8", errors="replace") as f:
            diff_text = f.read()
    else:
        if not token:
            if args.no_local_git_fallback:
                raise RuntimeError("GITHUB_TOKEN missing and no diff-file provided")
            diff_text = get_local_git_diff()
        else:
            owner, repo = repo_full.split("/", 1)
            diff_text = get_pr_diff_from_api(owner, repo, pr_number, token)

    if not diff_text.strip():
        raise RuntimeError("No diff text available")

    files = parse_unified_diff(diff_text)
    dependency_modules, dep_alerts = parse_dependency_changes(files)

    osv_alerts = try_osv_enrichment(dependency_modules, osv_enabled=osv_enabled)

    merged_alerts: List[DepAlert] = []
    seen = set()
    for a in dep_alerts + osv_alerts:
        k = (a.name.lower(), a.reason)
        if k in seen:
            continue
        seen.add(k)
        merged_alerts.append(a)

    metrics = compute_complexity_slop_metrics(files)
    risk_score = compute_risk_score(files, dependency_modules, merged_alerts)

    analysis_payload = {
        "riskScore": risk_score,
        "modifiedPaths": build_modified_paths_payload(files),
        "dependencyAlerts": [a.__dict__ for a in merged_alerts],
    }

    print(json.dumps(analysis_payload, indent=2))

    if args.dry_run:
        return 0

    if not token or pr_number == 0 or repo_full == "unknown/repo":
        return 0

    markdown = make_comment_markdown(
        repo_full=repo_full,
        pr_number=pr_number,
        risk_score=risk_score,
        files=files,
        dependency_modules=dependency_modules,
        dep_alerts=merged_alerts,
        metrics=metrics,
    )

    post_or_update_comment(repo_full=repo_full, pr_number=pr_number, token=token, markdown=markdown)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        print(f"triage_pr_firewall failed: {e}", file=sys.stderr)
        sys.exit(1)
