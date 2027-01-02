"""High-yield Pre-LLM discovery lanes feeding the orchestrator lead queue."""

from bounty_hunter.discovery.advisory_miner import (
    AdvisoryCandidate,
    DEPENDENCY_NOISE,
    DiffEnrichedAdvisoryMiner,
    SECURITY_WORDS,
    extract_diff_files_and_symbols,
    is_security_commit,
)
from bounty_hunter.discovery.ast_sweep import (
    DEPRIORITIZED_OWNERS,
    NEGATIVE_PATH,
    OVERSIZED_REPOS,
    PromotedHit,
    RepoCacheManager,
    RepoSweepReport,
    UnifiedASTSweeper,
    assess_repo_fixability,
)
from bounty_hunter.discovery.exposure_scanner import (
    ExposureScanner,
    TAKEOVER_FINGERPRINTS,
)
from bounty_hunter.discovery.js_miner import JSMiningReport, PassiveJSMiner
from bounty_hunter.discovery.lead_queue import (
    DiscoveryLead,
    LeadQueue,
    compute_composite_ev,
)
from bounty_hunter.discovery.protocol_scanner import (
    GRAPHQL_PATHS,
    OIDC_PATHS,
    OPENAPI_PATHS,
    SECURITY_TXT_PATHS,
    ProtocolScanner,
)
from bounty_hunter.discovery.scope_diff_sniper import ScopeDiffSniper
from bounty_hunter.discovery.stateful_scenarios import (
    ScenarioValidationError,
    StatefulScenarioEngine,
    parse_scenario,
)

__all__ = [
    "AdvisoryCandidate",
    "DEPENDENCY_NOISE",
    "DEPRIORITIZED_OWNERS",
    "DiffEnrichedAdvisoryMiner",
    "DiscoveryLead",
    "ExposureScanner",
    "GRAPHQL_PATHS",
    "JSMiningReport",
    "LeadQueue",
    "NEGATIVE_PATH",
    "OIDC_PATHS",
    "OPENAPI_PATHS",
    "OVERSIZED_REPOS",
    "PassiveJSMiner",
    "PromotedHit",
    "ProtocolScanner",
    "RepoCacheManager",
    "RepoSweepReport",
    "SECURITY_TXT_PATHS",
    "SECURITY_WORDS",
    "ScenarioValidationError",
    "ScopeDiffSniper",
    "StatefulScenarioEngine",
    "TAKEOVER_FINGERPRINTS",
    "UnifiedASTSweeper",
    "assess_repo_fixability",
    "compute_composite_ev",
    "extract_diff_files_and_symbols",
    "is_security_commit",
    "parse_scenario",
]
