"""Offline check that independently packaged FIN catalogs do not drift."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = [
    "security-risk-analyst/skills/financial-security/SKILL.md",
    "security-requirements-agent/skills/financial-security/SKILL.md",
    "appsec-agent/workspace/skills/financial-security-review/SKILL.md",
    "docs/financial-security.md",
]

class FinancialCatalogTests(unittest.TestCase):
    def test_catalog_parity(self):
        catalogs = []
        for name in FILES:
            content = (ROOT / name).read_text(encoding="utf-8")
            start = content.index("## Financial security controls (FIN v1.1)")
            end = content.index("Do not use the article's exercises against real services.", start)
            catalogs.append(content[start:end])
        self.assertTrue(all(c == catalogs[0] for c in catalogs))
        for i in range(1, 13):
            self.assertIn(f"| FIN-{i:02d} |", catalogs[0])

if __name__ == "__main__":
    unittest.main()
