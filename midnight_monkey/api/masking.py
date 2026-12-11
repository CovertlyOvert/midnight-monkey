"""Server-side IOC value masking for anonymous / public preview endpoints.

Full indicator values are only served to authenticated API key holders.
Anonymous users on the landing page receive masked representations so the
full value never reaches an unauthenticated browser.

Masking rules:
  sha256 / sha1 / md5  → first 8 hex chars + ****
  ipv4                 → first three octets + .***
  domain               → *** + last two labels (e.g. ***.github.com)
  url                  → scheme + host only, path replaced with /***
  cve                  → shown as-is (CVEs are public identifiers)
  default              → first 6 chars + ****
"""

import re
from urllib.parse import urlparse


def mask_value(value: str, ioc_type: str) -> str:
    """Return a masked representation safe for anonymous display."""
    t = ioc_type.lower()

    if t in ("sha256", "sha1", "md5"):
        visible = min(8, len(value))
        return value[:visible] + "****"

    if t == "ipv4":
        parts = value.split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.{parts[2]}.*"
        return value[:4] + ".*.*.*"

    if t == "domain":
        labels = value.split(".")
        if len(labels) >= 3:
            return "***." + ".".join(labels[-2:])
        if len(labels) == 2:
            return f"***." + labels[-1]
        return "***"

    if t == "url":
        try:
            parsed = urlparse(value)
            return f"{parsed.scheme}://{parsed.netloc}/***"
        except Exception:
            return value[:12] + "***"

    if t == "cve":
        return value  # CVE IDs are public

    # Default: show first 6 chars
    return value[:6] + "****" if len(value) > 6 else "****"
