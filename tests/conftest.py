"""Global pytest fixtures.

Removes ANTHROPIC_API_KEY from the test environment by default so that no
test accidentally calls the real Anthropic API. Tests that exercise the
semantic analyzer must inject a fake client explicitly (see test_semantic.py).
"""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _strip_anthropic_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
