"""Multi-platform bounty adapters, free mirrors, async duplicate search, and registry."""

from bounty_hunter.platforms.base import (
    CaptchaOrWallError,
    DuplicateHit,
    HttpFetcher,
    ObservedPage,
    PageObserver,
    PlatformAdapter,
    PlatformError,
    PlatformIdentity,
    PlatformSubmissionSchema,
    compute_scope_hash,
    default_http_fetch,
    detect_captcha_or_wall,
    normalize_http_origin,
    normalize_repo_slug,
)
from bounty_hunter.platforms.bugcrowd import BugcrowdAdapter
from bounty_hunter.platforms.direct_vendor import DirectVendorAdapter, parse_spec_text
from bounty_hunter.platforms.duplicates import DuplicateSearchReport, DuplicateSearchService
from bounty_hunter.platforms.hackenproof import HackenProofAdapter
from bounty_hunter.platforms.hackerone import HackerOneAdapter
from bounty_hunter.platforms.huntr import HuntrAdapter
from bounty_hunter.platforms.immunefi import ImmunefiAdapter
from bounty_hunter.platforms.intigriti import IntigritiAdapter
from bounty_hunter.platforms.mirrors import (
    BOUNTY_TARGETS_MIRROR_URLS,
    IMMUNEFI_FEED_URL,
    MirrorProgram,
    compute_scope_diffs,
    parse_bounty_targets_mirror,
    parse_immunefi_feed,
)
from bounty_hunter.platforms.registry import ProgramRegistry, RankedCandidate
from bounty_hunter.platforms.yeswehack import YesWeHackAdapter

__all__ = [
    "BOUNTY_TARGETS_MIRROR_URLS",
    "BugcrowdAdapter",
    "CaptchaOrWallError",
    "DirectVendorAdapter",
    "DuplicateHit",
    "DuplicateSearchReport",
    "DuplicateSearchService",
    "HackenProofAdapter",
    "HackerOneAdapter",
    "HttpFetcher",
    "HuntrAdapter",
    "IMMUNEFI_FEED_URL",
    "ImmunefiAdapter",
    "IntigritiAdapter",
    "MirrorProgram",
    "ObservedPage",
    "PageObserver",
    "PlatformAdapter",
    "PlatformError",
    "PlatformIdentity",
    "PlatformSubmissionSchema",
    "ProgramRegistry",
    "RankedCandidate",
    "YesWeHackAdapter",
    "compute_scope_diffs",
    "compute_scope_hash",
    "default_http_fetch",
    "detect_captcha_or_wall",
    "normalize_http_origin",
    "normalize_repo_slug",
    "parse_bounty_targets_mirror",
    "parse_immunefi_feed",
    "parse_spec_text",
]
