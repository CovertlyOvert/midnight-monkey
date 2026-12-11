"""MITRE ATT&CK and ATLAS STIX bundle loader.

Downloads bundles once and caches them locally. Extracts technique IDs and names
so the extraction pipeline can validate TTP mappings against the real enum.
"""

import json
import logging
from pathlib import Path

import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

from aif.config import get_settings

logger = logging.getLogger(__name__)

# Official STIX bundle sources
ATTACK_ENTERPRISE_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
ATLAS_URL = (
    "https://raw.githubusercontent.com/mitre-atlas/atlas-data/master/dist/ATLAS.json"
)


class MITRELoader:
    def __init__(self):
        settings = get_settings()
        self._cache_dir = settings.mitre_cache_dir
        self._cache_dir.mkdir(parents=True, exist_ok=True)
        self._attack_techniques: dict[str, str] = {}  # id → name
        self._atlas_techniques: dict[str, str] = {}

    @property
    def attack_technique_ids(self) -> set[str]:
        return set(self._attack_techniques.keys())

    @property
    def atlas_technique_ids(self) -> set[str]:
        return set(self._atlas_techniques.keys())

    def all_technique_ids(self, matrix: str) -> set[str]:
        if matrix == "attack":
            return self.attack_technique_ids
        if matrix == "atlas":
            return self.atlas_technique_ids
        return self.attack_technique_ids | self.atlas_technique_ids

    async def load(self) -> None:
        """Load both bundles (from cache or remote)."""
        await self._load_attack()
        await self._load_atlas()
        logger.info(
            "MITRE loaded: %d ATT&CK techniques, %d ATLAS techniques",
            len(self._attack_techniques),
            len(self._atlas_techniques),
        )

    async def _load_attack(self) -> None:
        bundle = await self._fetch_bundle("attack-enterprise.json", ATTACK_ENTERPRISE_URL)
        for obj in bundle.get("objects", []):
            if obj.get("type") != "attack-pattern":
                continue
            if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue
            tech_id = _extract_attack_id(obj)
            if tech_id:
                self._attack_techniques[tech_id] = obj.get("name", "")

    async def _load_atlas(self) -> None:
        bundle = await self._fetch_bundle("atlas.json", ATLAS_URL)
        # ATLAS uses a slightly different structure
        for obj in bundle.get("objects", []):
            if obj.get("type") != "attack-pattern":
                continue
            tech_id = _extract_atlas_id(obj)
            if tech_id:
                self._atlas_techniques[tech_id] = obj.get("name", "")

    async def _fetch_bundle(self, cache_filename: str, url: str) -> dict:
        cache_path = self._cache_dir / cache_filename
        if cache_path.exists():
            logger.debug("Loading MITRE bundle from cache: %s", cache_path)
            with cache_path.open() as f:
                return json.load(f)

        logger.info("Downloading MITRE bundle: %s", url)
        data = await _download_json(url)
        with cache_path.open("w") as f:
            json.dump(data, f)
        return data

    def refresh_cache(self) -> None:
        """Delete cached bundles so they are re-downloaded on next load()."""
        for fname in ("attack-enterprise.json", "atlas.json"):
            p = self._cache_dir / fname
            if p.exists():
                p.unlink()
                logger.info("Deleted MITRE cache: %s", p)

    def technique_name(self, matrix: str, technique_id: str) -> str | None:
        if matrix == "attack":
            return self._attack_techniques.get(technique_id)
        if matrix == "atlas":
            return self._atlas_techniques.get(technique_id)
        return None


@retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=5, max=30))
async def _download_json(url: str) -> dict:
    async with httpx.AsyncClient(timeout=120) as client:
        resp = await client.get(url)
        resp.raise_for_status()
        return resp.json()


def _extract_attack_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            ext_id = ref.get("external_id", "")
            if ext_id.startswith("T"):
                return ext_id
    return None


def _extract_atlas_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        source = ref.get("source_name", "")
        if "atlas" in source.lower():
            ext_id = ref.get("external_id", "")
            if ext_id.startswith("AML"):
                return ext_id
    # Fallback: check name pattern
    name = obj.get("name", "")
    if name.startswith("AML."):
        return name.split(" ")[0]
    return None


# Singleton loader — initialized at app startup via CLI/collector run
_loader: MITRELoader | None = None


def get_mitre_loader() -> MITRELoader:
    global _loader
    if _loader is None:
        _loader = MITRELoader()
    return _loader
