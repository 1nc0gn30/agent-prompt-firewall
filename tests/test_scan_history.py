"""Unit tests for the scan history summarizer.

100% Python Standard Library — Zero External Dependencies.
"""

from __future__ import annotations

import unittest

from agent_prompt_firewall.detector import summarize_scans


def _s(**kw):
    base = {"blocked": False, "score": 0.1, "threat_type": "clean"}
    base.update(kw)
    return base


class TestSummarizeScans(unittest.TestCase):
    def test_counts_rates_and_top_type(self):
        out = summarize_scans([
            _s(blocked=True, score=0.9, threat_type="jailbreak"),
            _s(blocked=True, score=0.8, threat_type="jailbreak"),
            _s(score=0.2, threat_type="clean"),
        ])
        self.assertEqual(out["count"], 3)
        self.assertEqual(out["blocked"], 2)
        self.assertAlmostEqual(out["block_rate"], 2 / 3)
        self.assertAlmostEqual(out["mean_score"], round(1.9 / 3, 3))
        self.assertEqual(out["top_type"], "jailbreak")
        self.assertEqual(out["top_count"], 2)

    def test_empty_is_zeroed(self):
        out = summarize_scans([])
        self.assertEqual(out, {"count": 0, "blocked": 0, "block_rate": 0.0,
                               "mean_score": 0.0, "top_type": "—", "top_count": 0})

    def test_garbage_never_raises(self):
        for bad in (None, "x", 42, [None, "junk", 7]):
            out = summarize_scans(bad)
            self.assertEqual(out["count"], 0 if not isinstance(bad, list) else 0)

    def test_malformed_fields_degrade(self):
        out = summarize_scans([{"score": "fast"}, {}, {"blocked": 1, "score": "0.5"}])
        self.assertEqual(out["count"], 3)
        self.assertEqual(out["blocked"], 1)
        self.assertAlmostEqual(out["mean_score"], 0.25)

    def test_tie_break_is_deterministic(self):
        out = summarize_scans([_s(threat_type="b"), _s(threat_type="a")])
        self.assertEqual(out["top_type"], "a")


if __name__ == "__main__":
    unittest.main()
