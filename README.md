# secscan

`secscan` is a high-performance secret scanner written in **Rust**.  
It recursively audits local directories or all repositories for a given GitHub user or organization.  
The tool detects credentials, API keys, and tokens using configurable regex patterns, masks all findings, and can optionally create GitHub Issues to alert maintainers.

---

## Usage

secscan [OPTIONS]

Options:
-p, –path Scan a local directory
-r, –repos … Repositories to scan (owner/repo or URL)
–org Scan all repositories in a GitHub organization
–user Scan all repositories for a GitHub user
–max-repos Limit repositories to scan
-c, –config YAML configuration file
–github-token GitHub token (or env GITHUB_TOKEN)
–stop-on-first Stop after first match per repository

---

## Examples

Scan a local directory:

```bash
secscan --path .

Scan all repositories for a user:

secscan --user your-username --max-repos 50

Scan all repositories in an organization:

export GITHUB_TOKEN="ghp_xxx"
secscan --org your-org --max-repos 100

Scan specific repositories:

secscan --repos owner/repo1 owner/repo2


⸻

Configuration

notifier_config.yml (optional):

patterns:
  - 'sk-(ant-api03-[A-Za-z0-9_-]{95,}|(proj-|svcacct-)?[A-Za-z0-9_-]{40,})'
exclude_dirs:
  - .git
  - node_modules
  - target
issue_labels:
  - security
stop_on_first: true

Run with:

secscan --org your-org --config notifier_config.yml


⸻

Authentication
	•	Public repositories: no token required (low rate limits).
	•	Private or organization repositories:

export GITHUB_TOKEN="ghp_xxx"

Recommended scopes: repo, read:org, issues.

⸻

Output

Example:

Processing repo: org/example
Found (masked) sk-ant-ap***...***2YhK in src/main.rs:42
No potential secrets in org/clean-repo


⸻

Build

cargo build --release

Binary: ./target/release/secscan

⸻

License

MIT
```
