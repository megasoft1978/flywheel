import unittest

from matrix_policy import paired, screen_promotes, screen_stop, selection_eligible, confirm_promotes, rank_finalist


def rows(statuses, agent=60, trial=70):
    return {str(i): {"status": status, "agent_seconds": agent, "trial_seconds": trial}
            for i, status in enumerate(statuses)}


class MatrixPolicyTests(unittest.TestCase):
    def test_paired_metrics_and_zero_baseline(self):
        stats = paired(rows(["fail", "pass"]), rows(["pass", "fail"], 30, 40))
        self.assertTrue(stats["valid"])
        self.assertEqual((stats["wins"], stats["losses"], stats["delta"]), (1, 1, 0))
        self.assertEqual(stats["ratio"], 2)
        self.assertIsNone(paired(rows(["fail"]), rows(["pass"]))["ratio"])

    def test_invalid_and_mismatched_pairs_block(self):
        self.assertFalse(paired(rows(["pass"]), rows(["pass", "fail"]))["valid"])
        bad = rows(["pass"])
        bad["0"]["agent_seconds"] = 0
        self.assertFalse(paired(bad, rows(["pass"]))["valid"])

    def test_screen_rules_and_zero_control(self):
        stats = paired(rows(["fail"] * 4), rows(["pass"] * 4))
        self.assertTrue(screen_promotes(stats))
        self.assertIsNone(screen_stop(stats, "standard"))
        self.assertFalse(selection_eligible(stats))

    def test_looped_slowdown_stops(self):
        stats = paired(rows(["pass"] * 4), rows(["pass"] * 4, 80, 80))
        self.assertIn("25% more", screen_stop(stats, "looped"))

    def test_selection_and_confirmation_gates(self):
        control = rows(["pass"] * 10 + ["fail"] * 10)
        candidate = rows(["pass"] * 10 + ["fail"] * 10, 45, 45)
        selection = paired(control, candidate)
        confirmation = paired(control, candidate)
        repeat = paired(rows(["pass"] * 10), rows(["pass"] * 10, 50, 50))
        self.assertTrue(selection_eligible(selection))
        self.assertTrue(confirm_promotes(selection, confirmation, repeat))

    def test_finalist_tie_break(self):
        a = paired(rows(["pass"] * 4), rows(["pass"] * 4, 40, 40))
        b = paired(rows(["pass"] * 4), rows(["pass"] * 4, 41, 41))
        a["preference"] = 2
        b["preference"] = 1
        self.assertEqual(rank_finalist({"a": a, "b": b}), "a")


if __name__ == "__main__":
    unittest.main()
