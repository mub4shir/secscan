use anyhow::{bail, Context, Result};
use clap::Parser;
use rayon::prelude::*;
use regex::Regex;
use reqwest::blocking::Client;
use reqwest::header::{ACCEPT, AUTHORIZATION, USER_AGENT};
use serde::Deserialize;
use serde_json; // for Value and json! macro
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;
use tempfile;
use walkdir::WalkDir;

/// secscan — fast secret scanner + optional GitHub notifier (Rust)
#[derive(Parser, Debug)]
#[command(author, version, about = "Fast secret scanner. Masks matches. Optionally creates GitHub issues.")]
struct Args {
    /// Path to scan (local). If omitted and --repos/--org/--user provided, clones remote repos temporarily.
    #[arg(short, long)]
    path: Option<PathBuf>,

    /// One or more GitHub repo specs (owner/repo or https://.../owner/repo.git)
    #[arg(short, long)]
    repos: Vec<String>,

    /// Scan all repos in this GitHub organization (requires token for private repos)
    #[arg(long)]
    org: Option<String>,

    /// Scan all repos for this GitHub user (public by default)
    #[arg(long)]
    user: Option<String>,

    /// Max number of repos to scan (useful for testing)
    #[arg(long)]
    max_repos: Option<usize>,

    /// YAML config file (optional)
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// GitHub token for listing repos / creating issues (or set GITHUB_TOKEN env var)
    #[arg(long)]
    github_token: Option<String>,

    /// Stop after first match per repository/path (fast)
    #[arg(long, default_value_t = true)]
    stop_on_first: bool,
}

#[derive(Debug, Deserialize)]
struct Config {
    patterns: Option<Vec<String>>,
    exclude_dirs: Option<Vec<String>>,
    include_exts: Option<Vec<String>>,
    issue_title: Option<String>,
    issue_labels: Option<Vec<String>>,
    stop_on_first: Option<bool>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            patterns: Some(vec![
                r"sk-(ant-api03-[A-Za-z0-9_-]{95,}|(proj-|svcacct-)?[A-Za-z0-9_-]{40,})".into(),
            ]),
            exclude_dirs: Some(vec![
                ".git".into(),
                "node_modules".into(),
                ".venv".into(),
                "venv".into(),
                "dist".into(),
                "build".into(),
                "target".into(),
            ]),
            include_exts: None,
            issue_title: Some("Potential exposed secret detected (masked)".into()),
            issue_labels: Some(vec!["security".into(), "secret-scanning".into()]),
            stop_on_first: Some(true),
        }
    }
}

#[derive(Debug)]
struct Finding {
    file: PathBuf,
    line: usize,
    masked: String,
}

fn is_text_file(path: &Path) -> bool {
    const SAMPLE: usize = 4096;
    match fs::File::open(path) {
        Ok(mut f) => {
            let mut buf = vec![0u8; SAMPLE];
            match f.read(&mut buf) {
                Ok(n) => {
                    if n == 0 {
                        return true;
                    }
                    buf.truncate(n);
                    !buf.contains(&0u8)
                }
                Err(_) => false,
            }
        }
        Err(_) => false,
    }
}

fn mask_secret(s: &str, keep_prefix: usize, keep_suffix: usize) -> String {
    let len = s.len();
    if len <= keep_prefix + keep_suffix {
        return format!("{}***", &s[..std::cmp::min(3, len)]);
    }
    let p = &s[..keep_prefix];
    let suf = &s[len - keep_suffix..];
    format!("{}***...***{}", p, suf)
}

fn scan_path(
    root: &Path,
    regexes: &[Regex],
    exclude_dirs: &[String],
    include_exts: &Option<Vec<String>>,
    stop_on_first: bool,
) -> Result<Vec<Finding>> {
    let mut entries: Vec<PathBuf> = Vec::new();

    for entry in WalkDir::new(root)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        // Exclude entries if any path component matches an excluded dir name
        if entry.path().components().any(|c| {
            let comp = c.as_os_str().to_string_lossy();
            exclude_dirs.iter().any(|d| comp.as_ref() == d.as_str())
        }) {
            continue;
        }

        // If include_exts set, only scan those extensions
        if let Some(exts) = include_exts {
            let file_ext = entry
                .path()
                .extension()
                .and_then(|s| s.to_str())
                .map(|s| s.to_lowercase());
            let allow = file_ext
                .as_deref()
                .map(|e| {
                    exts.iter().any(|want| {
                        let want = want.trim_start_matches('.').to_lowercase();
                        want == e
                    })
                })
                .unwrap_or(false);
            if !allow {
                continue;
            }
        }

        if is_text_file(entry.path()) {
            entries.push(entry.into_path());
        }
    }

    // Parallel scan files (stop early per-file; collect first overall if stop_on_first)
    let mut findings: Vec<Finding> = entries
        .par_iter()
        .filter_map(|path| {
            let content = fs::read_to_string(path).ok()?;
            for (lineno, line) in content.lines().enumerate() {
                for rx in regexes {
                    if let Some(m) = rx.find(line) {
                        let raw = m.as_str();
                        let masked = mask_secret(raw, 7, 4);
                        return Some(Finding {
                            file: path.clone(),
                            line: lineno + 1,
                            masked,
                        });
                    }
                }
            }
            None
        })
        .collect();

    if stop_on_first {
        findings.sort_by_key(|f| f.line);
        if let Some(first) = findings.into_iter().next() {
            return Ok(vec![first]);
        }
        return Ok(vec![]);
    }

    Ok(findings)
}

/// Parse repo spec like "owner/repo" or https url -> (owner, repo, git_url)
fn parse_repo_spec(spec: &str) -> Result<(String, String, String)> {
    if spec.starts_with("http") {
        let parts: Vec<&str> = spec.trim_end_matches('/').split('/').collect();
        if parts.len() < 2 {
            bail!("Bad repo URL: {}", spec);
        }
        let owner = parts[parts.len() - 2].to_string();
        let mut repo = parts[parts.len() - 1].to_string();
        if repo.ends_with(".git") {
            repo.truncate(repo.len() - 4);
        }
        Ok((owner, repo.clone(), spec.to_string()))
    } else if spec.contains('/') {
        let parts: Vec<&str> = spec.split('/').collect();
        let owner = parts[0].to_string();
        let repo = parts[1].to_string();
        Ok((owner.clone(), repo.clone(), format!("https://github.com/{owner}/{repo}.git")))
    } else {
        bail!("Bad repo spec: {}", spec)
    }
}

fn shallow_clone(target_dir: &Path, git_url: &str) -> Result<()> {
    let status = std::process::Command::new("git")
        .arg("clone")
        .arg("--depth")
        .arg("1")
        .arg("--no-tags")
        .arg(git_url)
        .arg(target_dir)
        .status()
        .with_context(|| "git clone failed (ensure git is installed & reachable)")?;

    if !status.success() {
        bail!("git clone returned non-zero for {}", git_url);
    }
    Ok(())
}

fn gh_headers(token: &str) -> reqwest::header::HeaderMap {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(USER_AGENT, "secscan/0.1".parse().unwrap());
    headers.insert(ACCEPT, "application/vnd.github+json".parse().unwrap());
    headers.insert(
        AUTHORIZATION,
        format!("Bearer {}", token).parse().expect("header parse"),
    );
    headers
}

/// Check if open issue with same title exists
fn gh_issue_exists(client: &Client, owner: &str, repo: &str, token: &str, title: &str) -> Result<bool> {
    let url = format!(
        "https://api.github.com/repos/{owner}/{repo}/issues?state=open&per_page=100",
        owner = owner,
        repo = repo
    );
    let res = client
        .get(&url)
        .headers(gh_headers(token))
        .send()
        .context("GitHub list issues request failed")?;

    if !res.status().is_success() {
        eprintln!("Warning: GitHub issues list failed: {}", res.status());
        return Ok(false);
    }
    let issues: serde_json::Value = res.json().unwrap_or(serde_json::Value::Null);
    if let Some(arr) = issues.as_array() {
        for it in arr {
            if let Some(t) = it.get("title").and_then(|v| v.as_str()) {
                if t == title {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn gh_create_issue(
    client: &Client,
    owner: &str,
    repo: &str,
    token: &str,
    title: &str,
    body: &str,
    labels: &[String],
) -> Result<Option<String>> {
    let url = format!("https://api.github.com/repos/{owner}/{repo}/issues", owner = owner, repo = repo);
    let mut payload = serde_json::json!({
        "title": title,
        "body": body,
    });
    if !labels.is_empty() {
        payload["labels"] = serde_json::json!(labels);
    }

    let res = client
        .post(&url)
        .headers(gh_headers(token))
        .json(&payload)
        .send()
        .context("GitHub create issue request failed")?;

    if res.status().is_success() {
        let v: serde_json::Value = res.json().unwrap_or(serde_json::Value::Null);
        if let Some(html) = v.get("html_url").and_then(|u| u.as_str()) {
            return Ok(Some(html.to_string()));
        }
        return Ok(None);
    } else {
        let status = res.status();
        let text = res.text().unwrap_or_default(); // consumes res
        eprintln!("Failed to create GitHub issue: {} - {}", status, text);
        return Ok(None);
    }
}

/// List repos for an org (all types visible to the token). Returns ["owner/repo", ...]
fn gh_list_org_repos(client: &Client, token: &str, org: &str, max: Option<usize>) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut page = 1usize;
    loop {
        let url = format!(
            "https://api.github.com/orgs/{org}/repos?type=all&per_page=100&page={page}",
            org = org, page = page
        );
        let res = client.get(&url).headers(gh_headers(token)).send()
            .with_context(|| format!("Listing org repos failed (page {page})"))?;
        if !res.status().is_success() {
            bail!("GitHub org repo list failed: {}", res.status());
        }
        let v: serde_json::Value = res.json().unwrap_or(serde_json::Value::Null);
        let arr = v.as_array().cloned().unwrap_or_default();
        if arr.is_empty() { break; }
        for r in arr {
            if let Some(full) = r.get("full_name").and_then(|x| x.as_str()) {
                out.push(full.to_string());
                if let Some(m) = max {
                    if out.len() >= m { return Ok(out); }
                }
            }
        }
        page += 1;
        // be gentle with the API
        sleep(Duration::from_millis(200));
    }
    Ok(out)
}

/// List repos for a user (public by default). Returns ["owner/repo", ...]
fn gh_list_user_repos(client: &Client, token: Option<&str>, user: &str, max: Option<usize>) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut page = 1usize;
    loop {
        let url = format!(
            "https://api.github.com/users/{user}/repos?type=all&per_page=100&page={page}",
            user = user, page = page
        );
        let mut req = client.get(&url);
        if let Some(t) = token {
            req = req.headers(gh_headers(t));
        } else {
            // unauthenticated still works for public repos, but lower rate limit
            let mut h = reqwest::header::HeaderMap::new();
            h.insert(USER_AGENT, "secscan/0.1".parse().unwrap());
            h.insert(ACCEPT, "application/vnd.github+json".parse().unwrap());
            req = req.headers(h);
        }
        let res = req.send().with_context(|| format!("Listing user repos failed (page {page})"))?;
        if !res.status().is_success() {
            bail!("GitHub user repo list failed: {}", res.status());
        }
        let v: serde_json::Value = res.json().unwrap_or(serde_json::Value::Null);
        let arr = v.as_array().cloned().unwrap_or_default();
        if arr.is_empty() { break; }
        for r in arr {
            if let Some(full) = r.get("full_name").and_then(|x| x.as_str()) {
                out.push(full.to_string());
                if let Some(m) = max {
                    if out.len() >= m { return Ok(out); }
                }
            }
        }
        page += 1;
        sleep(Duration::from_millis(200));
    }
    Ok(out)
}

fn format_issue_body(_repo: &str, f: &Finding) -> String {
    format!(
        "**What happened?**\nA potential secret was detected in this repository. The value below is masked intentionally.\n\n**Masked match:** `{masked}`  \n**Location:** `{file}`:{line}\n\n**Recommended actions**\n1. Rotate the affected key immediately.\n2. Purge it from git history with `git filter-repo` or BFG and force-push.\n3. Enable GitHub Secret Scanning & Push Protection or use a secrets manager.\n\n_This message was generated automatically by your organization's security tooling._",
        masked = f.masked,
        file = f.file.display(),
        line = f.line
    )
}

fn main() -> Result<()> {
    let args = Args::parse();

    // Load config (merge with defaults)
    let mut cfg = Config::default();
    if let Some(cfg_path) = args.config.as_ref() {
        let text = fs::read_to_string(cfg_path).context("Reading config file")?;
        let from_file: Config = serde_yaml::from_str(&text).context("Parsing YAML config")?;
        if let Some(p) = from_file.patterns { cfg.patterns = Some(p); }
        if let Some(e) = from_file.exclude_dirs { cfg.exclude_dirs = Some(e); }
        if let Some(i) = from_file.include_exts { cfg.include_exts = Some(i); }
        if let Some(t) = from_file.issue_title { cfg.issue_title = Some(t); }
        if let Some(l) = from_file.issue_labels { cfg.issue_labels = Some(l); }
        if let Some(s) = from_file.stop_on_first { cfg.stop_on_first = Some(s); }
    }

    let stop_on_first = args.stop_on_first && cfg.stop_on_first.unwrap_or(true);
    let patterns = cfg.patterns.clone().unwrap_or_default();
    let regexes: Vec<Regex> = patterns
        .iter()
        .map(|p| Regex::new(p).with_context(|| format!("Failed to compile regex: {}", p)))
        .collect::<Result<_>>()?;

    let exclude_dirs = cfg.exclude_dirs.clone().unwrap_or_default();
    let include_exts = cfg.include_exts.clone();

    // Local scan
    if let Some(path) = args.path.as_ref() {
        if !path.exists() {
            bail!("Path does not exist: {}", path.display());
        }
        println!("Scanning local path: {}", path.display());
        let findings = scan_path(path, &regexes, &exclude_dirs, &include_exts, stop_on_first)?;
        if findings.is_empty() {
            println!("✅ No potential secrets found.");
        } else {
            for f in &findings {
                println!("⚠️ Found (masked) {} @ {}:{}", f.masked, f.file.display(), f.line);
            }
        }
    }

    // Build repo list from flags (explicit list + org + user)
    let token_opt = args.github_token.clone().or_else(|| std::env::var("GITHUB_TOKEN").ok());
    let client = Client::builder()
        .danger_accept_invalid_certs(false)
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .context("Failed to build HTTP client")?;

    let mut repos_to_scan = args.repos.clone();

    if let Some(org) = args.org.as_ref() {
        let tok = token_opt.as_ref().ok_or_else(|| anyhow::anyhow!("--org requires a GitHub token (set --github-token or $GITHUB_TOKEN)"))?;
        println!("Listing repos for org: {}", org);
        let mut listed = gh_list_org_repos(&client, tok, org, args.max_repos)?;
        repos_to_scan.append(&mut listed);
    }

    if let Some(user) = args.user.as_ref() {
        println!("Listing repos for user: {}", user);
        let mut listed = gh_list_user_repos(&client, token_opt.as_deref(), user, args.max_repos)?;
        repos_to_scan.append(&mut listed);
    }

    // De-dup while preserving order
    if !repos_to_scan.is_empty() {
        let mut seen = std::collections::HashSet::new();
        repos_to_scan.retain(|r| seen.insert(r.clone()));
    }

    // Remote repos scanning
    if !repos_to_scan.is_empty() {
        let issue_token = token_opt.as_ref(); // for issue creation (optional)

        for repo_spec in &repos_to_scan {
            match parse_repo_spec(repo_spec) {
                Ok((owner, repo, git_url)) => {
                    println!("Processing repo: {}/{}", owner, repo);

                    let tmpdir = tempfile::tempdir().context("creating tmpdir")?;
                    let repo_dir = tmpdir.path().join("repo");
                    fs::create_dir_all(&repo_dir).ok();
                    if let Err(e) = shallow_clone(&repo_dir, &git_url) {
                        eprintln!("Failed to clone {}: {}", git_url, e);
                        continue;
                    }

                    let findings = scan_path(&repo_dir, &regexes, &exclude_dirs, &include_exts, stop_on_first)?;
                    if findings.is_empty() {
                        println!("✅ No potential secrets in {}/{}", owner, repo);
                        continue;
                    }

                    let f = &findings[0];
                    println!(
                        "⚠️ Found (masked) {} in {}/{} @ {}:{}",
                        f.masked,
                        owner,
                        repo,
                        f.file.display(),
                        f.line
                    );

                    // Create GitHub issue if token provided
                    if let Some(tok) = issue_token {
                        let title = cfg
                            .issue_title
                            .clone()
                            .unwrap_or_else(|| "Potential exposed secret detected (masked)".into());
                        let labels = cfg.issue_labels.clone().unwrap_or_default();

                        match gh_issue_exists(&client, &owner, &repo, tok, &title) {
                            Ok(true) => println!("Issue with same title already exists; skipping creation."),
                            Ok(false) => {
                                let body = format_issue_body(&format!("{}/{}", owner, repo), f);
                                match gh_create_issue(&client, &owner, &repo, tok, &title, &body, &labels) {
                                    Ok(Some(url)) => println!("📝 Opened issue: {}", url),
                                    Ok(None) => eprintln!("Failed to get issue URL after creation."),
                                    Err(e) => eprintln!("Failed to create issue: {}", e),
                                }
                            }
                            Err(e) => eprintln!("Warning: could not verify existing issues: {}", e),
                        }
                    } else {
                        println!("No GitHub token provided; not creating an issue. (Set GITHUB_TOKEN or --github-token)");
                    }
                }
                Err(e) => eprintln!("Bad repo spec '{}': {}", repo_spec, e),
            }
        }
    }

    Ok(())
}