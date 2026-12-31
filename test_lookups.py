"""Tests of the look-ups: the numbers they give against numbers counted a second
way, straight from the raw logs with a few lines of plain Python."""
import gzip
import hashlib
import json
import os
import random
import unittest
from statistics import median

import lookups
import run

HERE = run.HERE
CASES = run.read_json("build", "cases.json")
TRUTH = run.read_json("build", "truth", "truth.json")
SOURCES = run.read_json("sources.json")


def raw_rows(recording, log):
    """Every row of a raw log as a list of cells, plus the place of each column."""
    entry = next(f for f in SOURCES["files"] if f["recording"] == recording and f["log"] == log)
    path = os.path.join(HERE, "data", recording, log + ".log" + (".gz" if entry["gz"] else ""))
    places, rows = {}, []
    with (gzip.open if entry["gz"] else open)(path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            cells = line.rstrip("\n").split("\t")
            if line.startswith("#fields"):
                places = {name: i for i, name in enumerate(cells[1:])}
            elif not line.startswith("#"):
                rows.append(cells)
    return rows, places


class AgainstTheRawLogs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw, cls.keys, cls.books = {}, {}, {}

    @classmethod
    def tearDownClass(cls):
        for book in cls.books.values():
            book.close()

    def open(self, case):
        """The raw connection rows of the case's recording, its key and its look-ups."""
        name = case["recording_file"]
        if name not in self.books:
            self.keys[name] = run.read_json("build", "truth", name + ".key.json")
            self.raw[name] = raw_rows(self.keys[name]["recording"], "conn")
            self.books[name] = lookups.Lookups(name)
        return self.raw[name], self.keys[name], self.books[name]

    def check_case(self, case):
        (rows, at), key, book = self.open(case)
        secret = TRUTH[case["id"]]
        real_pc, server, port = secret["computers"][0], secret["server"], str(secret["port"])
        pc = key["addresses"][real_pc]
        self.assertEqual(case["alarms"][0]["computer"], pc)
        self.assertEqual(case["server"], key["addresses"][server])
        mine = [r for r in rows if r[at["id.orig_h"]] == real_pc and r[at["id.resp_h"]] == server
                and r[at["id.resp_p"]] == port]
        times = sorted(float(r[at["ts"]]) for r in mine)
        answer = book.calls(pc, case["server"], case["port"], "", 5)
        self.assertEqual(answer["calls"], len(mine), case["id"])
        self.assertEqual(answer["calls"], case["alarms"][0]["calls"])            # and what beacons.py counted
        self.assertEqual(answer["first"], lookups.say_time(times[0] + key["shift_seconds"]))
        self.assertEqual(answer["last"], lookups.say_time(times[-1] + key["shift_seconds"]))
        gaps = [b - a for a, b in zip(times, times[1:])]
        self.assertAlmostEqual(answer["pause_seconds"]["usual"], median(gaps), delta=0.006)
        self.assertEqual(sum(answer["how_they_ended"].values()), len(mine))
        self.assertEqual(answer["left_out"]["lines"], len(mine) - len(answer["lines"]))
        sent = [int(r[at["orig_bytes"]]) for r in mine if r[at["orig_bytes"]] != "-"]
        if sent:
            self.assertEqual(answer["bytes_sent"]["usual"], round(median(sent), 2))
            self.assertEqual(answer["bytes_sent"]["not_measured"], len(mine) - len(sent))
        # about_server: everybody who calls it, on any port
        to_server = [r for r in rows if r[at["id.resp_h"]] == server]
        about = book.about_server(case["server"])
        self.assertEqual(about["calls_it_got"], len(to_server))
        self.assertEqual(about["bytes_from_it"], sum(int(r[at["resp_bytes"]]) for r in to_server if r[at["resp_bytes"]] != "-"))
        callers = {(r[at["id.orig_h"]], r[at["id.resp_p"]], r[at["proto"]]) for r in to_server}
        self.assertEqual(len(about["who_calls_it"]) + about["left_out"]["who_calls_it"], len(callers))
        self.assertEqual(case["computers_calling_server"], len({r[at["id.orig_h"]] for r in to_server}))
        # about_computer
        made = [r for r in rows if r[at["id.orig_h"]] == real_pc]
        computer = book.about_computer(pc)
        self.assertEqual(computer["calls_it_made"], len(made))
        self.assertEqual(sum(computer["calls_per_hour"]), len(made))
        self.assertEqual(computer["calls_it_got"], sum(r[at["id.resp_h"]] == real_pc for r in rows))
        # around the first call: ten minutes before and after
        middle = int(times[0])                       # the look-up takes whole seconds
        window = [r for r in made if abs(float(r[at["ts"]]) - middle) <= 600]
        around = book.around(pc, answer["first"], 10)
        self.assertEqual(around["calls_it_made"], len(window))
        places = {(r[at["id.resp_h"]], r[at["id.resp_p"]], r[at["proto"]]) for r in window}
        self.assertEqual(len(around["destinations"]) + around["left_out"]["destinations"], len(places))

    def test_every_real_case(self):
        for case in CASES:
            if TRUTH[case["id"]]["truth"] == "real":
                with self.subTest(case=case["id"]):
                    self.check_case(case)

    def test_25_other_cases(self):
        others = [c for c in CASES if TRUTH[c["id"]]["truth"] != "real"]
        for case in random.Random(7).sample(others, 25):
            with self.subTest(case=case["id"]):
                self.check_case(case)

    def test_dns_questions_and_web_requests(self):
        """The big recording has a DNS and a web log. Count the alarms on port 53 and port 80 there."""
        big = next(c["recording_file"] for c in CASES if TRUTH[c["id"]]["recording"] == "rita-sample")
        key = run.read_json("build", "truth", big + ".key.json")
        real = {token: address for address, token in key["addresses"].items()}
        book = lookups.Lookups(big)
        self.addCleanup(book.close)
        dns, at = raw_rows(key["recording"], "dns")
        on_53 = sorted((c for c in CASES if c["recording_file"] == big and c["port"] == 53),
                       key=lambda c: -c["alarms"][0]["calls"])
        self.assertGreater(sum(r[at["id.resp_h"]] == real[on_53[0]["server"]] for r in dns), 100000)
        for case in on_53[:8]:
            to_it = [r for r in dns if r[at["id.resp_h"]] == real[case["server"]]]
            answer = book.names_asked(case["server"])
            self.assertEqual(answer.get("questions", 0), len(to_it), case["id"])
            if to_it:
                self.assertEqual(answer["different_names"], len({r[at["query"]] for r in to_it}))
                self.assertEqual(sum(answer["types"].values()), len(to_it))
        http, at = raw_rows(key["recording"], "http")
        checked = 0
        for case in [c for c in CASES if c["recording_file"] == big and c["port"] == 80][:8]:
            pc = case["alarms"][0]["computer"]
            mine = [r for r in http if r[at["id.orig_h"]] == real[pc] and r[at["id.resp_h"]] == real[case["server"]]]
            answer = book.web_requests(pc, case["server"])
            self.assertEqual(answer["requests"], len(mine), case["id"])
            if mine:
                self.assertEqual(sum(n for _, n in answer["methods"]) + 0, len(mine))
                checked += 1
        self.assertGreater(checked, 0)


class OtherAlarms(unittest.TestCase):
    """Version 2: a look-up also says where a name leads, and which other alarms the day had."""

    def lab(self):
        return [c for c in CASES if TRUTH[c["id"]]["recording"] == "rita-sample"]

    def test_the_name_that_version_1_missed(self):
        """Two alarms are the lab's DNS servers asking for the name of the beacon's server. Version 1 closed them."""
        beacon = next(c for c in self.lab() if TRUTH[c["id"]]["truth"] == "real" and c["port"] == 443)
        book = lookups.Lookups(beacon["recording_file"])
        self.addCleanup(book.close)
        led = []
        for case in self.lab():
            if case["port"] == 53:
                for row in book.names_asked(case["server"]).get("most_asked", []):
                    if row["leads_to"] != "no address in the answers":
                        led += [(case["id"], to["alarm_of_its_own"]) for to in row["leads_to"] if to["server"] == beacon["server"]]
        self.assertEqual(led, [("case-029", "yes, port 443")])

    def test_alarms_are_counted_right(self):
        """Every computer and server: as many alarms as the cases of its recording have for it."""
        for name in {c["recording_file"] for c in CASES}:
            here = [c for c in CASES if c["recording_file"] == name]
            book = lookups.Lookups(name)
            of_pc, of_server = {}, {}
            for case in here:
                for alarm in case["alarms"]:
                    of_pc[alarm["computer"]] = of_pc.get(alarm["computer"], 0) + 1
                    of_server[case["server"]] = of_server.get(case["server"], 0) + 1
            for pc, n in of_pc.items():
                answer = book.about_computer(pc)
                self.assertEqual(len(answer["alarms_of_this_computer"]) + answer["left_out"]["alarms_of_this_computer"], n)
            for server, n in list(of_server.items())[:20]:
                answer = book.about_server(server)
                self.assertEqual(len(answer["alarms_for_it"]) + answer["left_out"]["alarms_for_it"], n)
                self.assertTrue(all(row["usual_pause"] for row in answer["alarms_for_it"]))
            book.close()

    def test_no_alarm_is_for_a_call_from_the_internet(self):
        for case in CASES:
            self.assertTrue(case["server"].startswith("server-"), case["id"])
            self.assertTrue(all(a["computer"].startswith("pc-") for a in case["alarms"]), case["id"])


class Shape(unittest.TestCase):
    def test_every_answer_is_small_and_says_what_it_left_out(self):
        sizes = []
        for case in CASES:
            book = lookups.Lookups(case["recording_file"])
            pc, server = case["alarms"][0]["computer"], case["server"]
            answers = [book.about_computer(pc), book.about_server(server), book.names_asked(server),
                       book.names_asked(pc), book.calls(pc, server, case["port"], "", 20),
                       book.web_requests(pc, server), book.around(pc, lookups.say_time(book.first + 900), 60)]
            book.close()
            for answer in answers:
                size = len(json.dumps(answer))
                sizes.append(size)
                self.assertLessEqual(size, lookups.MAX_CHARS, (case["id"], answer))
                self.assertIsInstance(answer["left_out"], dict)
        self.assertGreater(max(sizes), 2000)                      # so the limit was really tried

    def test_beacons_py_is_the_unchanged_tool(self):              # the same file as in github.com/LennyPaz/calling-home
        with open(os.path.join(HERE, "beacons.py"), "rb") as f:
            self.assertEqual(hashlib.sha256(f.read()).hexdigest(),
                             "f5249608ac917ec3d03accc38e1ac022ae09f59bfa44c6cc3f7eef1ac067705c")

    def test_fit_counts_what_it_drops(self):
        answer = lookups.fit({"rows": [{"n": i, "text": "x" * 50} for i in range(200)], "left_out": {"rows": 7}})
        self.assertLessEqual(len(json.dumps(answer)), lookups.MAX_CHARS)
        self.assertEqual(len(answer["rows"]) + answer["left_out"]["rows"], 207)

    def test_missing_logs_are_said_not_guessed(self):
        for only_conn in CASES:
            book = lookups.Lookups(only_conn["recording_file"])
            self.addCleanup(book.close)
            if not book.has["dns"]:
                break
        pc, server = only_conn["alarms"][0]["computer"], only_conn["server"]
        self.assertEqual(book.names_asked(server)["note"], "no DNS log in this recording")
        self.assertEqual(book.web_requests(pc, server)["note"], "no web log in this recording")
        about = book.about_server(server)
        self.assertEqual(about["names_that_led_here"], "no DNS log in this recording")
        self.assertEqual(about["web_hosts"], "no web log in this recording")
        self.assertEqual(about["tls_note"], "no TLS log in this recording")

    def test_unknown_names_are_an_error(self):
        book = lookups.Lookups(CASES[0]["recording_file"])
        self.addCleanup(book.close)
        with self.assertRaises(ValueError):
            book.about_server("server-9999999")
        with self.assertRaises(ValueError):
            book.run("drop_tables", {})

    def test_the_files_are_read_only(self):
        book = lookups.Lookups(CASES[0]["recording_file"])
        self.addCleanup(book.close)
        with self.assertRaises(Exception):
            book.db.execute("delete from conn")


if __name__ == "__main__":
    unittest.main()
