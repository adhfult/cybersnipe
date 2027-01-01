"""Read-only USD summaries of this workspace's cost ledger for desktop and terminal views."""

from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from functools import lru_cache
from pathlib import Path
import re
import sqlite3

from .config_io import load_yaml_file
from .recovery import checked_path, database_generation, read_only


def _amount(value):
    try:
        number = Decimal(str(value))
    except InvalidOperation:
        return None
    if not number.is_finite() or not 0 <= number < 10**15:
        return None
    if not number:
        return Decimal(0)
    return number if number.adjusted() >= -100 else None


def _money(value, *, detail=False):
    if value is None:
        return "Unknown"
    if value == 0:
        return "$0.00"
    if detail:
        if value < Decimal("0.00000001"):
            return "<$0.00000001"
        whole, fraction = f"{value:.8f}".split(".")
        return f"${whole}." + fraction.rstrip("0").ljust(2, "0")
    if value < Decimal("0.01"):
        return "<$0.01"
    if value >= 10**12:
        return f"${value:.2E}"
    return f"${value.quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)}"


def card(status):
    report = status.get("spend_report")
    if report:
        return report["label"]
    return _money(_amount(status.get("daily_spend_usd")))


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _estimate(prices, provider, model, inputs, outputs, cached):
    if not all(type(n) is int and n >= 0 for n in (inputs, outputs, cached)):
        return None
    if cached > inputs or not (inputs or outputs):
        return None
    bare = model.removeprefix(provider + "/")
    keys = (f"{provider}/{model}", f"{provider}:{model}", f"{provider}/{bare}",
            f"{provider}:{bare}", model, bare)
    rate = next((prices[k] for k in keys if k in prices), None)
    if isinstance(rate, (list, tuple)) and len(rate) == 2:
        incoming, outgoing = rate
        hit = incoming
    elif isinstance(rate, dict):
        incoming = rate.get("input", rate.get("input_per_million"))
        outgoing = rate.get("output", rate.get("output_per_million"))
        hit = rate.get("cached_input", rate.get("cached_input_per_million", incoming))
    else:
        return None
    total = Decimal(0)
    for count, raw in ((inputs - cached, incoming), (cached, hit), (outputs, outgoing)):
        if count:
            price = _amount(raw)
            if price is None:
                return None
            total += count * price
    return total / 1_000_000


@dataclass
class _Spend:
    recorded: Decimal = Decimal(0)
    estimated: Decimal = Decimal(0)
    estimates: int = 0
    missing: int = 0
    calls: int = 0

    def combine(self, item):
        self.recorded += item.recorded
        self.estimated += item.estimated
        self.estimates += item.estimates
        self.missing += item.missing
        self.calls += item.calls

    @property
    def total(self):
        return self.recorded + self.estimated

    def add(self, cost, prices, local, provider, model, tokens):
        self.calls += 1
        amount = _amount(cost)
        if amount is None:
            self.missing += 1
        elif amount > 0:
            # A positive ledger entry already includes any fallback calculation.
            self.recorded += amount
        elif not local:
            estimate = _estimate(prices, provider, model, *tokens)
            if estimate is None:
                self.missing += 1
            else:
                self.estimated += estimate
                self.estimates += 1


def provider_label(provider):
    if (re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]{0,47}", provider)
            and not re.fullmatch(r"[A-Za-z0-9]{32,}", provider)
            and not provider.lower().startswith(("sk-", "sk_", "ghp_", "ghs_", "github_pat_",
                                                 "xox", "aiza", "gsk_", "akia", "asia"))):
        return provider
    return "Other provider"


def _provider_lines(groups, providers):
    aliases = {}
    for provider, account in sorted(groups.items()):
        name = provider_label(provider)
        alias = _mapping(providers.get(provider)).get("api_key_env")
        if isinstance(alias, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,54}_(?:KEY|TOKEN|PAT)", alias):
            aliases.setdefault(alias, []).append(name)
        calls = "1 call" if account.calls == 1 else f"{account.calls} calls"
        amount = _money(account.total, detail=True)
        if account.missing:
            amount = f"{amount} priced" if account.total else "Unpriced"
        yield ""
        yield f"{name}    ·    {calls}    ·    {amount}"
        if account.estimates:
            yield (f"Recorded {_money(account.recorded, detail=True)}    ·    "
                   f"Estimated from current rates {_money(account.estimated, detail=True)}")
        if account.missing:
            yield f"Unpriced calls    {account.missing}"
    if aliases:
        yield ""
        yield "Current key names"
        for alias, names in sorted(aliases.items()):
            yield f"{alias}    ·    {', '.join(names)}"


def _report(day, groups, providers):
    total = sum((g.total for g in groups.values()), Decimal(0))
    estimates = sum(g.estimates for g in groups.values())
    missing = sum(g.missing for g in groups.values())
    label = ("~" if estimates else "") + _money(total)
    if missing:
        label = label + "+" if total else "Unpriced"
    details = [f"Workspace spend  ·  {day} UTC", ""]
    if not groups:
        details.append("No usage recorded today.")
    else:
        if total or not missing:
            details.append(f"{'Known subtotal' if missing else 'Total'}    {_money(total, detail=True)} USD")
        if missing:
            details.append(f"Unpriced calls excluded    {missing}")
        details.extend(_provider_lines(groups, providers))
    details.extend(("", "Recorded amounts can include earlier estimates. ~ means current token prices "
                    "were also used. + means some calls have no usable price.",
                    "Key names reflect current settings. The ledger does not identify past keys or "
                    "include usage outside this workspace. Check the provider invoice for final charges."))
    return {"label": label, "text": "\n".join(details)}


def _config_version(root):
    for name in ("routing.yaml", "routing.json"):
        path = root / "config" / name
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            return None
        if info.st_size <= 2 * 1024 * 1024:
            return (path, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, info.st_size)
        break


def _settings(version):
    if version is None:
        return {}
    try:
        return load_yaml_file(checked_path(version[0]))
    except Exception:
        # A malformed optional price file must not hide recorded charges or
        # copy sensitive parser diagnostics into a report.
        return {}


def _read_period(root, prefix, config_version):
    """Group one UTC day or month in a single read transaction using the time index."""
    groups = {}
    providers = prices = {}
    with read_only(root / "state" / "pipeline.db") as db:
        db.execute("PRAGMA busy_timeout=100")
        rows = db.execute("""
            SELECT created_at, provider, model, cost_usd, input_tokens, output_tokens, cached_tokens
            FROM cost_ledger WHERE created_at GLOB ?
        """, (prefix + "*",))
        for stamp, provider, model, cost, *tokens in rows:
            if not groups:
                settings = _settings(config_version)
                providers = _mapping(settings.get("providers"))
                prices = _mapping(settings.get("pricing_per_million"))
            if not isinstance(provider, str) or not isinstance(model, str):
                raise ValueError("Invalid ledger identifiers")
            # Schema 4 writes canonical UTC timestamps, including migrated rows.
            day = stamp[:10]
            instant = datetime.fromisoformat(stamp)
            if (stamp[10:11] != "T" or instant.date().isoformat() != day
                    or instant.tzinfo != timezone.utc):
                raise ValueError("Invalid ledger date")
            local = _mapping(providers.get(provider)).get("local") is True
            key = (day, provider)
            if key not in groups:
                groups[key] = _Spend()
            groups[key].add(cost, prices, local, provider, model, tokens)
    return groups, providers


@lru_cache(maxsize=4)
def _snapshot(root, day, generation, config_version):
    if generation[0] is None:
        return _report(day, {}, {})
    rows, providers = _read_period(root, day + "T", config_version)
    return _report(day, {name: row for (_, name), row in rows.items()}, providers)


def daily_report(workspace, *, now=None):
    """Cache only rendered summaries, invalidated by midnight, ledger or price changes."""
    day = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).date().isoformat()
    try:
        root = Path(workspace).expanduser().absolute()
        generation = database_generation(root / "state" / "pipeline.db")
        return _snapshot(root, day, generation, _config_version(root)).copy()
    except (OSError, ValueError, sqlite3.Error):
        return {"label": "Unknown", "text": f"Unable to read the workspace cost ledger for {day} UTC. "
                "Refresh to try again. No zero balance was assumed."}
