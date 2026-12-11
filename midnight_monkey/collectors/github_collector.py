"""GitHub collector: repo metadata, releases, and fork count for seed frameworks."""

import logging
from datetime import UTC, datetime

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
                    releases = await self._fetch_releases(repo_url)
                    docs.extend(releases)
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
            assets_text = "\n".join(
                f"  - {a['name']} sha256={a.get('digest', 'N/A')} size={a['size']}"
                for a in rel.get("assets", [])
            )
            text = (
                f"Release: {rel.get('tag_name', '')}\n"
                f"Name: {rel.get('name', '')}\n"
                f"Published: {rel.get('published_at', '')}\n"
                f"Prerelease: {rel.get('prerelease', False)}\n"
                f"Body:\n{rel.get('body', '')}\n"
                f"Assets:\n{assets_text}\n"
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
