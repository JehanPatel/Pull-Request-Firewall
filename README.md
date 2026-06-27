# PR Firewall (Triage Firewall for Pull Requests)

Stateless automation that triages incoming GitHub Pull Requests by analyzing the PR diff **in-memory** and posting a **single structured Markdown comment** back to the PR thread.

## Features
- **Trigger-ready for GitHub Actions** (`pull_request`: `opened`, `synchronize`)
- Fetches PR unified diff via GitHub REST API (no local DB)
- Computes:
  - `riskScore` (0–100)
  - `modifiedPaths` categorized by risk tier
  - `dependencyAlerts` for dependency/import/lockfile changes (offline heuristics)
- Posts/updates a single comment tagged with:
  - `<!-- triage-pr-firewall -->`

## Files
- `triage-pr-firewall/triage_pr_firewall.py` — main script
- `.github/workflows/pr-triage-firewall.yml` — GitHub Actions workflow

## How it’s wired in GitHub Actions
Workflow: `.github/workflows/pr-triage-firewall.yml`

It:
1. Checks out the repo
2. Runs:
   - `python triage-pr-firewall/triage_pr_firewall.py`
3. Uses `secrets.GITHUB_TOKEN` for GitHub API access

### Required workflow permissions
The workflow uses:
- `pull-requests: write`
- `contents: read`

If you use a custom permissions model, ensure the workflow can **write PR comments**.

## Configuration / Environment Variables
The script primarily relies on the standard GitHub Actions environment:

### Required
- `GITHUB_TOKEN` (workflow provides `${{ secrets.GITHUB_TOKEN }}`)
- `GITHUB_REPOSITORY`
- `GITHUB_EVENT_PATH` (used to extract PR number)

### Optional (advanced)
- `GH_TOKEN` — alternative token env var
- `REPO_FULL_NAME` and `PR_NUMBER` — used for local testing if GitHub env vars are missing

## Operation modes

### Default (GitHub Actions)
Fetches PR diff using the GitHub REST API and posts the comment.

### Dry-run (analysis only)
Run analysis but don’t post a comment:
```bash
python triage-pr-firewall/triage_pr_firewall.py --dry-run
```

### Local diff file mode (no GitHub API)
Provide a local unified diff file:
```bash
python triage-pr-firewall/triage_pr_firewall.py --diff-file ./example_pr.diff
```

If you also add `--dry-run`, it will only compute and print JSON.

## Output: Machine-readable JSON
The script prints JSON to stdout, with the schema:

```json
{
  "riskScore": 0,
  "modifiedPaths": [
    {
      "path": "src/example.js",
      "category": "CORE_SYSTEM|APPLICATION_LOGIC|STATIC_ASSETS",
      "additions": 12,
      "deletions": 3
    }
  ],
  "dependencyAlerts": [
    {
      "name": "some-module",
      "reason": "..."
    }
  ]
}
```

## Output: PR Markdown comment
The posted comment includes:
- A high-contrast banner tier based on `riskScore`:
  - 🟢 Low Impact
  - 🟡 Review Required
  - 🔴 High Risk / Dependency Shift
- A grouped Markdown tree of modified paths by category
- Dependency alert bullets (if any)
- A normalized machine-readable JSON block

## Notes on “dependency security database”
This implementation uses **offline heuristics** (typosquatting-like patterns + a small listed high-risk module set) rather than querying an external service (OSV/Snyk/etc.).

If you want to upgrade to real vulnerability intelligence, you can extend `parse_dependency_changes()` to query OSV or GitHub Advisory APIs.

## Known limitations (practical)
- Diff parsing is unified-diff based and heuristic (not a full AST parser).
- Dependency detection focuses on **added lines** and common import patterns.
- “AST & blast-radius mapping” is approximated by **path/category risk heuristics**.

## Account-wide rollout (GitHub Enterprise / Organizations)
If you want this to run across multiple repositories, the typical approach is to create a **reusable workflow** (or a GitHub App / GitHub Action that’s referenced by each repo).

### Option A (recommended): Reusable workflow
1. Put the workflow (and script) in a central repo, e.g. `org/security-automation`.
2. In each target repo, add a lightweight workflow that calls the reusable workflow.

This makes updates centralized: you update the central workflow/script once.

### Option B: GitHub App / custom action distribution
Package the Python script as a GitHub Action (Docker or `action.yml`) hosted in a central repo.
Then each repo can reference `org/action-repo@ref`.

### Option C: Organization-level workflow policies
Some orgs enforce required workflows with policy tooling.
(Exact steps vary by GitHub plan/tools.)

## Repo-specific quick setup checklist
1. Ensure the repository has `.github/workflows/pr-triage-firewall.yml`
2. Ensure GitHub Actions permissions allow PR comment writes
3. Create/verify the workflow token:
   - `GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}`
4. Commit the following changes:
   - `triage-pr-firewall/triage_pr_firewall.py`
   - `.github/workflows/pr-triage-firewall.yml`


## Example workflow step (standalone)
If you want to place it elsewhere:
```yaml
- name: PR Firewall triage
  env:
    GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
  run: |
    python triage-pr-firewall/triage_pr_firewall.py
```

