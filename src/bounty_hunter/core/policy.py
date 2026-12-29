"""Shared freshness policy. All consumers use the same bounded durations."""
from dataclasses import dataclass
from datetime import timedelta
import math

CEILING = timedelta(days=1)


@dataclass(frozen=True)
class Limits:
    scope: timedelta = CEILING
    review: timedelta = CEILING
    approval: timedelta = CEILING

    def hours(self):
        return {k: v.total_seconds() / 3600 for k, v in vars(self).items()}


def limits(config):
    pipe = config.pipeline.get("pipeline", {} if config.sources.get("pipeline", "default") == "default" else None)
    if not isinstance(pipe, dict):
        raise ValueError("expected pipeline settings")
    for key in ("dispatch_enabled", "cron_paused", "allow_active_testing_default"):
        if key in pipe and type(pipe[key]) is not bool:
            raise ValueError(f"{key} must be boolean")
    values = {}
    for name in ("scope", "review", "approval"):
        key = f"max_{name}_age_hours"
        raw = pipe.get(key, 24)
        try:
            hours = float(raw)
        except (TypeError, ValueError, OverflowError):
            raise ValueError(f"{key} must be numeric") from None
        if isinstance(raw, bool) or not math.isfinite(hours) or not 0 < hours <= 24:
            raise ValueError(f"{key} violates 24h fail-closed ceiling")
        values[name] = timedelta(hours=hours)
        if not values[name]:
            raise ValueError(f"{key} below clock resolution")
    return Limits(**values)
