"""Fictional ledger entries only. No provider, environment file or active store."""

from datetime import datetime, timezone
from pathlib import Path
import json
import sqlite3
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from bounty_hunter.core import spend
from bounty_hunter.core.spend import card, daily_report


TODAY = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)


def configure(root, settings):
    folder = root / "config"
    folder.mkdir(exist_ok=True)
    (folder / "routing.json").write_text(json.dumps(settings), encoding="utf-8")


@pytest.fixture
def ledger(tmp_path):
    path = tmp_path / "state" / "pipeline.db"
    path.parent.mkdir()
    db = sqlite3.connect(path)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("""CREATE TABLE cost_ledger (
        provider TEXT, model TEXT, cost_usd REAL, input_tokens INTEGER,
        output_tokens INTEGER, cached_tokens INTEGER, created_at TEXT)""")

    def add(provider="alpha", model="chat", cost=0, inputs=1000, outputs=200,
            cached=0, at=TODAY.isoformat()):
        with db:
            db.execute("INSERT INTO cost_ledger VALUES (?, ?, ?, ?, ?, ?, ?)",
                       (provider, model, cost, inputs, outputs, cached, at))

    try:
        yield add
    finally:
        db.close()


def test_recorded_amount_wins_and_routers_with_shared_alias_are_counted_once(tmp_path, ledger, monkeypatch):
    ledger(cost=.025)
    ledger("beta", cost=.027)
    ledger(model="alpha/chat", cost=.005)
    monkeypatch.setenv("SHARED_API_KEY", "this-must-never-appear")
    settings = {"providers": {name: {"api_key_env": "SHARED_API_KEY"} for name in ("alpha", "beta")},
                "pricing_per_million": {"chat": [5000, 5000]}}
    configure(tmp_path, settings)
    report = daily_report(tmp_path, now=TODAY)
    assert report["label"] == "$0.06"
    assert "$0.057 USD" in report["text"]
    assert "2 calls    ·    $0.03" in report["text"] and "1 call    ·    $0.027" in report["text"]
    assert "SHARED_API_KEY    ·    alpha, beta" in report["text"]
    assert "this-must-never-appear" not in str(report)
    assert "Estimated from current" not in str(report)


def test_price_precedence_cached_subset_and_unpriced_calls(tmp_path, ledger):
    ledger(model="alpha/chat", cached=500)  # (500*2 + 500*.2 + 200*5) / 1M
    ledger("beta", cached=500)  # (1000*4 + 200*10) / 1M
    ledger("third", model="unpriced")
    ledger("home")
    settings = {"providers": {"home": {"local": True}, "third": {"api_key_env": "invalid/key-value"}},
                "pricing_per_million": {"chat": [50, 50], "beta:chat": [4, 10],
                                        "alpha/chat": {"input": 2, "cached_input": .2, "output_per_million": 5}}}
    configure(tmp_path, settings)
    report = daily_report(tmp_path, now=TODAY)
    assert report["label"] == "~<$0.01+"
    assert "Known subtotal    $0.0081 USD" in report["text"]
    assert "$0.0021" in report["text"] and "$0.006" in report["text"]
    assert "Unpriced calls excluded    1" in report["text"]
    assert "invalid/key-value" not in report["text"]


def test_indexed_utc_day_and_subcent_display(tmp_path, ledger, monkeypatch):
    ledger(cost=100, at="2025-12-31T23:59:59.999999+00:00")
    ledger(cost=.000001, at="2026-01-01T00:00:00+00:00")
    ledger(cost=.000002, at="2026-01-01T23:59:59.999999+00:00")
    ledger(cost=.105, at="2026-01-02T00:00:00+00:00")
    settings = Mock(wraps=spend._settings)
    monkeypatch.setattr(spend, "_settings", settings)
    now = datetime.fromisoformat("2026-01-02T00:01:00+03:00")
    report = daily_report(tmp_path, now=now)
    assert report["label"] == "<$0.01" and "$0.000003 USD" in report["text"]
    assert daily_report(tmp_path, now=now) == report
    settings.assert_called_once()
    assert daily_report(tmp_path, now=TODAY.replace(day=2))["label"] == "$0.11"
    assert daily_report(tmp_path, now=TODAY.replace(day=3))["label"] == "$0.00"


def test_refresh_tracks_settings_and_uncheckpointed_writes(tmp_path, ledger):
    ledger()
    assert daily_report(tmp_path, now=TODAY)["label"] == "Unpriced"
    (tmp_path / "config").mkdir()
    (tmp_path / "config/routing.yaml").write_text("pricing_per_million:\n  chat: [10, 50]\n", encoding="utf-8")
    assert daily_report(tmp_path, now=TODAY)["label"] == "~$0.02"
    ledger(cost=.75)
    assert daily_report(tmp_path, now=TODAY)["label"] == "~$0.77"


def test_unknown_does_not_become_free(tmp_path, ledger):
    ledger(cost=-1)
    ledger(model="bad_rate")
    ledger(model="broken", cached=1001)
    ledger(inputs=0, outputs=0)
    ledger(cost=float("inf"))
    rates = {"bad_rate": [float("nan"), 1], "broken": [1, 2]}
    configure(tmp_path, {"pricing_per_million": rates})
    report = daily_report(tmp_path, now=TODAY)
    assert report["label"] == "Unpriced"
    assert "Unpriced calls excluded    5" in report["text"]
    assert card({"daily_spend_usd": float("inf")}) == "Unknown"


def test_no_writes_for_absent_or_corrupt_ledger(tmp_path):
    assert daily_report(tmp_path)["label"] == "$0.00"
    assert not list(tmp_path.iterdir())
    (tmp_path / "state").mkdir()
    path = tmp_path / "state/pipeline.db"
    path.write_bytes(b"invalid")
    assert daily_report(tmp_path)["label"] == "Unknown"
    assert path.read_bytes() == b"invalid"


def test_malformed_pricing_keeps_charges_and_hides_error_context(tmp_path, ledger):
    ledger(cost=.51)
    ledger()
    (tmp_path / "config").mkdir()
    (tmp_path / "config/routing.yaml").write_text("private-value: [", encoding="utf-8")
    report = daily_report(tmp_path, now=TODAY)
    assert report["label"] == "$0.51+"
    assert "Unpriced calls excluded    1" in report["text"]
    assert "private-value" not in str(report)


def test_status_and_details_share_one_snapshot_without_exporting_key_names(tmp_path, ledger, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "standalone/native"))
    import desktop

    ledger(cost=.000002, at=datetime.now(timezone.utc).isoformat())
    config = {"providers": {"alpha": {"api_key_env": "SYNTHETIC_API_KEY"}}}
    configure(tmp_path, config)
    monkeypatch.setitem(sys.modules, "workspace_ui", SimpleNamespace(
        workspace_status=lambda _: {"daily_spend_usd": 0.0, "initialized": True}))
    app = desktop.Desktop.__new__(desktop.Desktop)
    app.status = app._read_status(tmp_path)
    app.light = False
    app.campaign_thread = None
    app.fg = "white"
    app._plain_window = Mock()
    assert app._autonomy_metric_items(app.status)[-1][1] == "<$0.01"
    app.spend_details()
    assert "SYNTHETIC_API_KEY" in app._plain_window.call_args.args[1]
    assert "SYNTHETIC_API_KEY" not in str(app.support_report())
