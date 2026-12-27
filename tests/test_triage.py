# SPDX-License-Identifier: Apache-2.0
import unittest
from agentapis.triage import analyze_catalog, render_markdown


class TestAgentApisTriage(unittest.TestCase):
    def test_detects_thin_categories_duplicates_and_mcp(self):
        cat = {
            "entries": [
                {"id": "a", "category": "korea-local", "access": "official_allowed", "mcp": True, "healthcheck_url": "https://a.example/health"},
                {"id": "a", "category": "developer-and-code", "access": "api_only", "x402": {"supported": True}},
            ]
        }
        rep = analyze_catalog(cat, thin_threshold=5)
        self.assertEqual(rep["totalEntries"], 2)
        self.assertEqual(rep["duplicateIds"], ["a"])
        self.assertEqual(rep["mcpExplicit"], 1)
        self.assertEqual(rep["x402Enabled"], 1)
        self.assertIn("korea-local", rep["thinCategories"])
        md = render_markdown(rep)
        self.assertIn("Duplicate IDs", md)


if __name__ == "__main__":
    unittest.main()
