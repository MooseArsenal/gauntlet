"""AI-assist configuration (suite contract): on only when GAUNTLET_AI_ENABLED
is truthy AND a key is present AND the SDK is importable; ANTHROPIC_API_KEY
first, GAUNTLET_LLM_API_KEY as a deprecated fallback; the pre-flag
GAUNTLET_LLM_PROVIDER=anthropic configuration keeps working with one warning."""
import logging
import pathlib

import pytest

from app import llm

_VARS = ("GAUNTLET_AI_ENABLED", "ANTHROPIC_API_KEY", "GAUNTLET_LLM_PROVIDER", "GAUNTLET_LLM_API_KEY",
         "GAUNTLET_LLM_MODEL")


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    for v in _VARS:
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setattr(llm, "_warned", set())


def test_off_by_default_and_needs_all_three(monkeypatch):
    assert llm.enabled() is False and llm.provider() == ""
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k-not-real")
    assert llm.enabled() is False                      # a key alone is not consent
    monkeypatch.setenv("GAUNTLET_AI_ENABLED", "1")
    assert llm.enabled() is True and llm.provider() == "anthropic"
    monkeypatch.setattr(llm, "sdk_available", lambda: False)
    assert llm.enabled() is False                      # no SDK, no feature (no raw-HTTP path)
    monkeypatch.undo()


@pytest.mark.parametrize("flag,on", [("1", True), ("true", True), ("YES", True), ("on", True),
                                     ("0", False), ("false", False), ("no", False), ("maybe", False)])
def test_flag_values(monkeypatch, flag, on):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k-not-real")
    monkeypatch.setenv("GAUNTLET_AI_ENABLED", flag)
    assert llm.enabled() is on


def test_flag_without_key_is_off(monkeypatch):
    monkeypatch.setenv("GAUNTLET_AI_ENABLED", "1")
    assert llm.enabled() is False


def test_key_precedence_and_deprecated_fallback(monkeypatch, caplog):
    monkeypatch.setenv("GAUNTLET_LLM_API_KEY", "legacy-not-real")
    with caplog.at_level(logging.WARNING, logger="gauntlet.llm"):
        assert llm.api_key() == "legacy-not-real"
        assert llm.api_key() == "legacy-not-real"
    notes = [r.getMessage() for r in caplog.records]
    assert notes == ["GAUNTLET_LLM_API_KEY is deprecated; set ANTHROPIC_API_KEY instead"]  # once
    assert "legacy-not-real" not in caplog.text                                         # never the value
    monkeypatch.setenv("ANTHROPIC_API_KEY", "new-not-real")
    assert llm.api_key() == "new-not-real"
    assert llm._client().api_key == "new-not-real"


def test_legacy_provider_configuration_still_enables_with_one_warning(monkeypatch, caplog):
    monkeypatch.setenv("GAUNTLET_LLM_PROVIDER", "anthropic")
    monkeypatch.setenv("GAUNTLET_LLM_API_KEY", "legacy-not-real")
    with caplog.at_level(logging.WARNING, logger="gauntlet.llm"):
        assert llm.enabled() is True and llm.enabled() is True and llm.provider() == "anthropic"
    notes = sorted(r.getMessage() for r in caplog.records)
    assert notes == ["GAUNTLET_LLM_API_KEY is deprecated; set ANTHROPIC_API_KEY instead",
                     "GAUNTLET_LLM_PROVIDER is deprecated; set GAUNTLET_AI_ENABLED=1 instead"]
    assert "legacy-not-real" not in caplog.text


def test_explicit_off_beats_the_legacy_provider(monkeypatch):
    monkeypatch.setenv("GAUNTLET_LLM_PROVIDER", "anthropic")
    monkeypatch.setenv("GAUNTLET_LLM_API_KEY", "legacy-not-real")
    monkeypatch.setenv("GAUNTLET_AI_ENABLED", "0")
    assert llm.enabled() is False


def test_unsupported_legacy_provider_does_not_enable(monkeypatch):
    monkeypatch.setenv("GAUNTLET_LLM_PROVIDER", "openai")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k-not-real")
    assert llm.enabled() is False


def test_model_default_and_override(monkeypatch):
    assert llm.model() == "claude-opus-5-5"
    monkeypatch.setenv("GAUNTLET_LLM_MODEL", "claude-sonnet-5-5")
    assert llm.model() == "claude-sonnet-5-5"


def test_no_raw_http_path_to_the_provider():
    """Every model call goes through the SDK client in app/llm.py."""
    app_dir = pathlib.Path(llm.__file__).resolve().parent
    for path in app_dir.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "api.anthropic.com" not in text, path.name
        assert "/v1/messages" not in text, path.name
        if "import anthropic" in text:
            assert path.name == "llm.py", f"{path.name} imports the SDK directly"
