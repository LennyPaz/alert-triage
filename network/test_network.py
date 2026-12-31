"""Tests for the whole-network part, with a made-up recording. No download, no AI, no key.

    python3 -m unittest discover network
"""
import json
import os
import random
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

import count
import lookups
import make_cases

HEAD = "StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,sTos,dTos,TotPkts,TotBytes,SrcBytes,Label\n"
BOT, CLEAN, OTHER = "147.32.84.165", "147.32.84.170", "147.32.80.{}"
ATTACKER, SHOP = "60.190.223.75", "74.125.232.195"


def flow(second, source, target, port, label="Background", proto="tcp", way="   ->", state="FSPA_FSPA", total=480, sent=180):
    start = time.strftime("%Y/%m/%d %H:%M:%S", time.gmtime(1313000000 + int(second))) + f".{int(second % 1 * 1e6):06d}"
    return second, f"{start},1.0,{proto},{source},1234,{way},{target},{port},{state},0,0,4,{total},{sent},flow={label}\n"


def made_up():
    """Four hours: a bot that calls home once a minute and sends spam, a clean computer, 90 timers nobody marked, and calls from outside."""
    dice, rows = random.Random(3), []
    rows += [flow(i * 60 + dice.random(), BOT, ATTACKER, 888, "From-Botnet-V42-TCP-CC6-Plain-HTTP-Encrypted-Data") for i in range(240)]
    rows += [flow(3000 + i * 20, BOT, f"8.{i % 200}.3.4", 25, "From-Botnet-V42-TCP-Attempt-SPAM", state="S_", total=180) for i in range(400)]
    rows += [flow(1000 + i * 40, CLEAN, SHOP, 443, "From-Normal-V42-Grill") for i in range(300)]
    for k in range(90):
        udp = k % 3 == 1
        rows += [flow(i * 200 + k, OTHER.format(k % 30 + 1), f"74.125.{k}.7", (80, 123, 993)[k % 3], proto="udp" if udp else "tcp",
                      state="CON" if udp else "FSPA_FSPA") for i in range(60)]
    rows += [flow(i * 77, "9.9.9.9", "147.32.80.9", 80) for i in range(200)]                 # a timer from outside: not ours to flag
    rows += [flow(i * 200 + dice.random() * 100, "147.32.1.1", "5.5.5.5", 1234, way="  <-") for i in range(60)]
    return HEAD + "".join(line for _, line in sorted(rows))


class Flows(unittest.TestCase):
    def test_endings_in_the_words_of_zeek(self):
        for proto, state, received, zeek in [("udp", "CON", 90, "SF"), ("udp", "INT", 0, "S0"), ("tcp", "S_", 0, "S0"), ("tcp", "S_RA", 60, "REJ"),
                                             ("tcp", "FSPA_FSPA", 300, "SF"), ("tcp", "PA_PA", 300, "OTH"), ("tcp", "SPA_SPA", 300, "S1"),
                                             ("tcp", "SRPA_FSPA", 300, "RSTO"), ("tcp", "SPA_SRPA", 300, "RSTR")]:
            self.assertEqual(make_cases.ending(proto, state, received), zeek, state)

    def test_a_flow_is_written_from_the_side_that_began(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "42-x.binetflow")
            with open(path, "w", encoding="utf-8") as f:
                f.write(HEAD + flow(0, "147.32.1.1", "5.5.5.5", 1234, way="  <-", total=480, sent=180)[1].replace(",1234,  <-", ",80,  <-"))
            only, = make_cases.read_flows(path)
        self.assertEqual((only.computer, only.server, only.server_port), ("5.5.5.5", "147.32.1.1", 80))
        self.assertEqual((only.sent, only.received), (300, 180))


class Cases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.folder.cleanup)
        cls.build = os.path.join(cls.folder.name, "build")
        os.makedirs(os.path.join(cls.build, "truth"))
        path = os.path.join(cls.folder.name, "42-made-up.binetflow")
        with open(path, "w", encoding="utf-8") as f:
            f.write(made_up())
        with mock.patch.object(make_cases, "BUILD", cls.build), mock.patch.object(make_cases.cases, "load_owners", lambda entry: None), \
                mock.patch.object(make_cases.cases, "owner_of", lambda real, owners: "Somebody"):
            cls.chosen, cls.numbers = make_cases.build_recording(path)

    def kinds(self):
        return [kind for _, truth in self.chosen for kind in truth["kinds"]]

    def test_every_known_computer_is_in_and_sixty_others(self):
        self.assertEqual(self.numbers["alerts"], 92)
        self.assertEqual([self.kinds().count(k) for k in make_cases.KINDS], [1, 0, 1, make_cases.OTHERS])

    def test_the_attackers_server_is_marked_only_in_the_truth(self):
        (case, truth), = [(c, t) for c, t in self.chosen if "attacker" in t["kinds"]]
        self.assertEqual((truth["server"], truth["port"]), (ATTACKER, 888))
        self.assertNotIn("attacker", json.dumps(case))

    def test_no_real_address_reaches_the_agent(self):
        shown = json.dumps([case for case, _ in self.chosen]).encode()
        for name in os.listdir(self.build):
            if name.endswith(".sqlite"):
                with open(os.path.join(self.build, name), "rb") as f:
                    shown += f.read()
        for real in (BOT, CLEAN, ATTACKER, SHOP, "147.32.", "From-Botnet", "From-Normal", "2011"):
            self.assertNotIn(real.encode(), shown, real)

    def test_a_missing_field_is_not_an_unknown_service(self):
        case, _ = self.chosen[0]
        with mock.patch.object(lookups, "BUILD", self.build):
            book = lookups.Lookups(case["recording_file"])
            answer = book.calls(case["alarms"][0]["computer"], case["server"], case["port"])
            book.close()
        self.assertEqual(answer["services_zeek_saw"], "this kind of recording has no such field")

    def test_calls_from_outside_raise_no_alert(self):
        self.assertNotIn("9.9.9.9", [c for _, t in self.chosen for c in t["computers"]])


class Counting(unittest.TestCase):
    def test_only_the_random_cases_are_scaled_up(self):
        cases = [{"id": f"c{i}", "alarms": [{}] * n} for i, n in enumerate((2, 1, 1, 1, 1))]
        truth = {"c0": {"recording": "42", "kinds": ["infected", "infected"]}, **{f"c{i}": {"recording": "42", "kinds": ["unknown"]} for i in range(1, 5)}}
        numbers = [{"recording": "42", "alerts": 102, "alerts_of_unknown_cases": 100}]
        middle, low, high = count.estimate(cases, truth, numbers, lambda c: c["id"] in ("c0", "c1"), tries=200)
        self.assertEqual(middle, 2 + 100 / 4)
        self.assertLess(low, middle)
        self.assertGreater(high, middle)


if __name__ == "__main__":
    unittest.main()
