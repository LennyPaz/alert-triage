"""Tests of the counting in score.py and tricks.py, with made-up cases and verdicts."""
import unittest

import score

CASES = [{"id": f"c{n}", "split": "test", "server": "server-0001", "port": 443,
          "computers_calling_server": 1 if n % 2 else 3, "alarms": [{}] * (1 + n % 3)} for n in range(8)]
KINDS = ["real", "real", "bad", "bad", "benign", "benign", "unnamed", "unnamed"]
TRUTH = {c["id"]: {"truth": kind, "recording": "rec-a" if n < 4 else "rec-b",
                   "expected": "look closer" if kind in ("real", "bad") else "harmless"}
         for n, (c, kind) in enumerate(zip(CASES, KINDS))}


def line(case, verdict, repeat=0, model="m"):
    return {"case": case, "model": model, "repeat": repeat, "split": "test", "verdict": verdict,
            "outcome": "verdict" if verdict else "no verdict", "dollars": 0.5, "seconds": 2, "how_sure": 70,
            "what_it_is": "something", "reasons": [{"what_i_saw": "a thing", "which_lookup": "calls"}],
            "against": "-", "cannot_know": "-"}


class Counting(unittest.TestCase):
    def test_one_row(self):
        said = dict(zip((c["id"] for c in CASES),
                        ["look closer", "harmless", "look closer", None, "harmless", "look closer", "harmless", "look closer"]))
        row = score.count(CASES, TRUTH, lambda case: said[case["id"]], lambda case: (0.5, 2))
        self.assertEqual(row["cases"], 8)
        self.assertEqual(row["alarms"], sum(len(c["alarms"]) for c in CASES))
        self.assertEqual(row["real kept"], "1 of 2")
        self.assertEqual(row["bad kept"], "1 of 2")             # no verdict is not "kept"
        self.assertEqual(row["benign closed"], "1 of 2")
        self.assertEqual(row["unnamed closed"], "1 of 2")
        self.assertEqual(row["still open"], 5)                  # everything that isn't "harmless"
        self.assertEqual(row["no verdict"], 1)
        self.assertEqual((row["dollars"], row["seconds"]), ("4.00", 16))

    def test_two_simple_rules(self):
        everything = score.count(CASES, TRUTH, score.everything)
        self.assertEqual((everything["real kept"], everything["benign closed"], everything["still open"]), ("2 of 2", "0 of 2", 8))
        one = score.count(CASES, TRUTH, score.one_computer)
        self.assertEqual((one["real kept"], one["bad kept"], one["benign closed"]), ("1 of 2", "1 of 2", "1 of 2"))

    def test_report_lists_mistakes_but_not_unnamed_cases(self):
        lines = [line("c0", "harmless"), line("c2", "look closer"), line("c4", "look closer"), line("c6", "look closer"),
                 line("c0", "look closer", repeat=1), line("c2", "look closer", repeat=1)]
        text = score.report(lines, CASES, TRUTH, rules=[("everything", score.everything)])
        self.assertIn("m, 4 of 8 cases done", text)
        mistakes = text.split("## Every mistake")[1]
        self.assertIn("**c0**", mistakes)                        # a real one closed
        self.assertIn("**c4**", mistakes)                        # a benign one kept open
        self.assertNotIn("**c2**", mistakes)
        self.assertNotIn("**c6**", mistakes)                     # unnamed: neither right nor wrong
        self.assertIn("a thing (calls)", mistakes)
        self.assertIn("1 of 2 cases got the same answer every time", text)
        self.assertIn("c0 (real: harmless / look closer)", text)
        self.assertIn("| all | 7 | 4 | 0 of 1 | 1 of 1 | 0 of 1 | 0 of 1 | 3 | 0 | 2.00 | 8 |", text)

    def test_the_rule_for_well_known_names(self):
        cases = {c["id"]: c for c in score.read_json("build", "cases.json")}
        truth = score.read_json("build", "truth", "truth.json")
        tune = [c for c in cases.values() if c["split"] == "tune"]
        for case in tune:
            if case["port"] == 123:
                self.assertEqual(score.well_known(case), "harmless")
        google = next(c for c in tune if truth[c["id"]]["server"] == "8.8.8.8")
        self.assertEqual((score.clock_sync(google), score.well_known(google)), ("look closer", "harmless"))
        for case in tune:
            if truth[case["id"]]["truth"] == "real":
                self.assertEqual(score.well_known(case), "look closer")

    def test_servers_named_besides_the_alarm(self):
        servers = {"recording": "rec-a", "controllers": [["server-0002", 443], ["server-0003", None]],
                   "labels": {"server-0004:80": "malicious", "server-0005:80": "benign"}}
        kinds = [score.kind_of_server(s, p, servers) for s, p in
                 (("server-0002", 443), ("server-0002", 80), ("server-0003", 9), ("server-0004", 80), ("server-0005", 80))]
        self.assertEqual(kinds, ["attacker", "nobody knows", "attacker", "attack traffic", "ordinary"])
        cases = [{**CASES[n], "recording_file": "file-a"} for n in (0, 1)]
        lines = [{**line("c0", "harmless"), "also_worrying": [{"server": "server-0002", "port": 443, "why": "-"},
                                                              {"server": "server-0005", "port": 80, "why": "-"}]},
                 {**line("c1", "harmless"), "also_worrying": [{"server": "server-0001", "port": 443, "why": "the alarm itself"},
                                                              {"server": "server-0005", "port": 80, "why": "again"}]}]
        text = score.also_named(lines, cases, TRUTH, lambda file: servers)
        self.assertIn("| rec-a | NO alarm | 1 of 2 | 0 | 1 | 0 |", text)
        cases[0]["server"] = "server-0002"                       # now the attacker's server is an alarm of its own
        self.assertIn("| rec-a | has an alarm | 0 of 2 |", score.also_named(lines, cases, TRUTH, lambda file: servers))


if __name__ == "__main__":
    unittest.main()
