from __future__ import annotations

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from validate_security_portfolio_contract import validate_map  # noqa: E402


class RepositoryMapTests(unittest.TestCase):
    def test_map_is_descriptive(self) -> None:
        validate_map((ROOT / "AGENTS.md").read_text(encoding="utf-8"))

    def test_conflicting_maps_are_not_accepted(self) -> None:
        text = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        for changed in (
            text.replace('"grants": []', '"grants": ["write"]'),
            text.replace('"grants": []', '"grants": ["write"], "grants": []'),
            text.replace('"llm-safety-playbooks"', '"another-repo"'),
            text.replace('"main"', '"codex/*"'),
            text + "\nextra text",
            text + text,
            "Additional prose.\n" + text,
            text.replace("no permissions", "all permissions"),
        ):
            with self.subTest(case=changed[-64:]), self.assertRaises(SystemExit):
                validate_map(changed)
