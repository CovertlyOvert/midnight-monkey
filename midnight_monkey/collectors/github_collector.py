"""GitHub collector: repo metadata, releases, advisories, README, and security issues."""

import logging
import re
from datetime import datetime

import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

from midnight_monkey.collectors.base import BaseCollector, now_utc
from midnight_monkey.config import get_settings

logger = logging.getLogger(__name__)

GH_API = "https://api.github.com"


class GitHubCollector(BaseCollector):
    name = "github"

    def __init__(self, frameworks: list[dict]):
        self.frameworks = frameworks  # list of framework dicts from seed
        settings = get_settings()
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        if settings.github_token:
            headers["Authorization"] = f"Bearer {settings.github_token}"
        self._client = httpx.AsyncClient(headers=headers, timeout=30)

    async def collect(self) -> list[dict]:
        docs = []
        for fw in self.frameworks:
            repo_url = fw.get("upstream_repo")
            if not repo_url:
                continue
            try:
                repo_data = await self._fetch_repo(repo_url)
                if repo_data:
                    docs.append(repo_data)

                readme = await self._fetch_readme(repo_url)
                if readme:
                    docs.append(readme)

                releases = await self._fetch_releases(repo_url)
                docs.extend(releases)

                advisories = await self._fetch_advisories(repo_url)
                docs.extend(advisories)

                security_issues = await self._fetch_security_issues(repo_url)
                docs.extend(security_issues)

            except Exception as exc:
                logger.warning("GitHub collect failed for %s: %s", repo_url, exc)
        return docs

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    async def _fetch_repo(self, repo_url: str) -> dict | None:
        owner_repo = _extract_owner_repo(repo_url)
        if not owner_repo:
            return None
        resp = await self._client.get(f"{GH_API}/repos/{owner_repo}")
        resp.raise_for_status()
        data = resp.json()

        text = (
            f"Repository: {data.get('full_name', '')}\n"
            f"Description: {data.get('description', '')}\n"
            f"Stars: {data.get('stargazers_count', 0)}\n"
            f"Forks: {data.get('forks_count', 0)}\n"
            f"Topics: {', '.join(data.get('topics', []))}\n"
            f"Language: {data.get('language', '')}\n"
            f"Homepage: {data.get('homepage', '')}\n"
            f"License: {data.get('license', {}).get('spdx_id', '') if data.get('license') else ''}\n"
            f"Updated at: {data.get('updated_at', '')}\n"
        )

        return self._make_doc(
            source_id=None,
            url=repo_url,
            text_body=text,
            published_at=_parse_gh_date(data.get("updated_at")),
            meta={
                "kind": "github_repo",
                "full_name": data.get("full_name"),
                "stars": data.get("stargazers_count"),
                "forks": data.get("forks_count"),
                "topics": data.get("topics", []),
            },
        )

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    async def _fetch_readme(self, repo_url: str) -> dict | None:
        """Fetch and decode the repository README — rich source of IOCs and TTPs."""
        owner_repo = _extract_owner_repo(repo_url)
        if not owner_repo:
            return None
        resp = await self._client.get(
            f"{GH_API}/repos/{owner_repo}/readme",
            headers={"Accept": "application/vnd.github.raw+json"},
        )
        if resp.status_code in (404, 403):
            return None
        resp.raise_for_status()

        # Raw text via Accept: application/vnd.github.raw+json
        readme_text = resp.text[:16000]  # cap at 16 KB

        # Strip markdown image/badge syntax — not useful for IOC extraction
        readme_clean = re.sub(r"!\[.*?\]\(.*?\)", "", readme_text)
        readme_clean = re.sub(r"\[!\[.*?\]\(.*?\)\]\(.*?\)", "", readme_clean)

        if len(readme_clean.strip()) < 100:
            return None

        readme_url = f"{repo_url}/blob/HEAD/README.md"
        return self._make_doc(
            source_id=None,
            url=readme_url,
            text_body=f"README for {owner_repo}:\n\n{readme_clean}",
            published_at=now_utc(),
            meta={
                "kind": "github_readme",
                "owner_repo": owner_repo,
            },
        )

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    async def _fetch_releases(self, repo_url: str) -> list[dict]:
        owner_repo = _extract_owner_repo(repo_url)
        if not owner_repo:
            return []
        resp = await self._client.get(f"{GH_API}/repos/{owner_repo}/releases", params={"per_page": 10})
        if resp.status_code == 404:
            return []
        resp.raise_for_status()
        releases = resp.json()

        docs = []
        for rel in releases:
            # Build a text body that maximises extractable IOCs:
            # 1. Release body (often contains SHA256 checksums listed as text)
            # 2. Asset names and download URLs (sha256 often embedded in filename)
            assets_lines = []
            for a in rel.get("assets", []):
                assets_lines.append(
                    f"  asset: {a['name']}  url: {a['browser_download_url']}  size: {a['size']}"
                )

            body = rel.get("body") or ""
            text = (
                f"Release: {rel.get('tag_name', '')}\n"
                f"Name: {rel.get('name', '')}\n"
                f"Published: {rel.get('published_at', '')}\n"
                f"Prerelease: {rel.get('prerelease', False)}\n"
                f"Body:\n{body}\n"
                f"Assets:\n" + "\n".join(assets_lines) + "\n"
            )
            docs.append(self._make_doc(
                source_id=None,
                url=rel.get("html_url", repo_url),
                text_body=text,
                published_at=_parse_gh_date(rel.get("published_at")),
                meta={
                    "kind": "github_release",
                    "tag_name": rel.get("tag_name"),
                    "assets": [
                        {"name": a["name"], "size": a["size"], "download_url": a["browser_download_url"]}
                        for a in rel.get("assets", [])
                    ],
                },
            ))
        return docs

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    async def _fetch_advisories(self, repo_url: str) -> list[dict]:
        """Fetch GitHub Security Advisories (GHSA) — high-value CVE + hash source."""
        owner_repo = _extract_owner_repo(repo_url)
        if not owner_repo:
            return []
        resp = await self._client.get(
            f"{GH_API}/repos/{owner_repo}/security-advisories",
            params={"per_page": 20, "state": "published"},
        )
        # 404 = no advisories, 403 = private advisories not accessible
        if resp.status_code in (404, 403):
            return []
        resp.raise_for_status()
        advisories = resp.json()
        if not isinstance(advisories, list):
            return []

        docs = []
        for adv in advisories:
            cve_id = adv.get("cve_id") or ""
            ghsa_id = adv.get("ghsa_id") or ""
            severity = adv.get("severity") or ""
            summary = adv.get("summary") or ""
            description = adv.get("description") or ""

            # Vulnerable package info — package names, versions, ecosystems
            vuln_lines = []
            for v in adv.get("vulnerabilities", []):
                pkg = v.get("package", {})
                vuln_lines.append(
                    f"  package: {pkg.get('name', '')} ({pkg.get('ecosystem', '')}) "
                    f"vulnerable: {v.get('vulnerable_version_range', '')} "
                    f"fixed: {v.get('patched_versions', '')}"
                )

            # References — often contain PoC URLs, patch URLs, NVD links
            ref_lines = [f"  ref: {r.get('url', '')}" for r in adv.get("references", [])]

            text = (
                f"Security Advisory: {ghsa_id}\n"
                f"CVE: {cve_id}\n"
                f"Severity: {severity}\n"
                f"Summary: {summary}\n"
                f"Description:\n{description}\n"
                f"Vulnerabilities:\n" + "\n".join(vuln_lines) + "\n"
                "References:\n" + "\n".join(ref_lines) + "\n"
            )

            adv_url = adv.get("html_url") or f"https://github.com/{owner_repo}/security/advisories/{ghsa_id}"
            docs.append(self._make_doc(
                source_id=None,
                url=adv_url,
                text_body=text,
                published_at=_parse_gh_date(adv.get("published_at")),
                meta={
                    "kind": "github_advisory",
                    "ghsa_id": ghsa_id,
                    "cve_id": cve_id,
                    "severity": severity,
                    "owner_repo": owner_repo,
                },
            ))
        return docs

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    async def _fetch_security_issues(self, repo_url: str) -> list[dict]:
        """Fetch open issues labelled 'security' or 'vulnerability' — community-reported TTPs."""
        owner_repo = _extract_owner_repo(repo_url)
        if not owner_repo:
            return []

        docs = []
        for label in ("security", "vulnerability", "cve"):
            resp = await self._client.get(
                f"{GH_API}/repos/{owner_repo}/issues",
                params={"labels": label, "state": "all", "per_page": 10, "sort": "updated"},
            )
            if resp.status_code in (404, 403):
                continue
            if not resp.is_success:
                continue
            issues = resp.json()
            if not isinstance(issues, list):
                continue

            for issue in issues:
                if issue.get("pull_request"):
                    continue  # skip PRs
                title = issue.get("title") or ""
                body = (issue.get("body") or "")[:4000]
                issue_url = issue.get("html_url") or ""
                if not issue_url:
                    continue

                text = (
                    f"Issue #{issue.get('number')}: {title}\n"
                    f"State: {issue.get('state')}\n"
                    f"Labels: {', '.join(label['name'] for label in issue.get('labels', []))}\n"
                    f"Body:\n{body}\n"
                )
                docs.append(self._make_doc(
                    source_id=None,
                    url=issue_url,
                    text_body=text,
                    published_at=_parse_gh_date(issue.get("updated_at")),
                    meta={
                        "kind": "github_issue",
                        "issue_number": issue.get("number"),
                        "label": label,
                        "owner_repo": owner_repo,
                        "state": issue.get("state"),
                    },
                ))

        # Deduplicate by URL (same issue might match multiple labels)
        seen: set[str] = set()
        unique: list[dict] = []
        for d in docs:
            if d["url"] not in seen:
                seen.add(d["url"])
                unique.append(d)
        return unique

    async def aclose(self):
        await self._client.aclose()


def _extract_owner_repo(url: str) -> str | None:
    """Extract 'owner/repo' from a GitHub URL."""
    url = url.rstrip("/")
    for prefix in ("https://github.com/", "http://github.com/", "github.com/"):
        if url.startswith(prefix):
            parts = url[len(prefix):].split("/")
            if len(parts) >= 2:
                return f"{parts[0]}/{parts[1]}"
    return None


def _parse_gh_date(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
