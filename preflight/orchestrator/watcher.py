"""Change watcher: notices a deploy (version change) or a changed front-end bundle."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

from preflight.execution.client import ApiClient, Inconclusive
from preflight.recon.js_parser import bundle_hash
from preflight.recon.profile import DEFAULT_PROFILE, TargetProfile, dig

from .signals import api_calls

_SCRIPT = re.compile(r'<script[^>]+src="([^"]+)"')


@dataclass(frozen=True)
class Snapshot:
    version: str
    bundle: str  # hash of the concatenated front-end bundles
    calls: frozenset[str] = field(default=frozenset(), compare=False)  # API calls the bundle makes
    # (src, text) of each front-end bundle as fetched: recon maps this deploy from them without fetching
    # them again. Empty for a snapshot restored from a checkpoint.
    scripts: tuple[tuple[str, str], ...] = field(default=(), compare=False, repr=False)

    def changed_from(self, other: Snapshot | None) -> bool:
        return other is None or (self.version, self.bundle) != (other.version, other.bundle)


def version(client: ApiClient, profile: TargetProfile = DEFAULT_PROFILE) -> str:
    """The deployed version: one cheap GET through the gateway. An app with no version endpoint is told
    apart by its start page: a page that changed is a new deploy."""
    if not profile.version_path:
        page = client.call("GET", "/", label="watch: start page")
        if not page.ok:
            raise Inconclusive(f"start page returned HTTP {page.status}")
        return "page-" + hashlib.sha256(page.raw.encode()).hexdigest()[:8]
    ver = client.call("GET", profile.version_path, label="watch: version")
    value = dig(ver.json(), profile.version_field) if ver.ok else None
    if value is None:
        raise Inconclusive(f"version endpoint returned HTTP {ver.status}")
    return str(value)


def poll(client: ApiClient, profile: TargetProfile = DEFAULT_PROFILE) -> Snapshot:
    """Read the deployed version and hash the front-end bundle(s): the version, the index and each bundle,
    through the gateway."""
    ver = version(client, profile)
    page = client.call("GET", "/", label="watch: index")
    scripts = tuple((src, client.call("GET", src, label=f"watch: {src}").raw)
                    for src in _SCRIPT.findall(page.raw))
    js = "".join(text for _, text in scripts)
    return Snapshot(ver, bundle_hash(js), api_calls(js), scripts)
