"""Tests that nothing reaches the model that says which recording it is, or what the truth is.

They search everything a look-up can return: once through the look-ups of
every case, and once through every text and address stored in build/.
"""
import builtins
import contextlib
import glob
import io
import json
import os
import re
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone

import analyst
import cases
import hide
import lookups
import run
import tricks
from test_analyst import GOOD, StandIn, reply, use

HERE = run.HERE
CASES = run.read_json("build", "cases.json")
TRUTH = run.read_json("build", "truth", "truth.json")
NAMES = hide.load_names()
WORDS = [w.lower() for w in NAMES["must_not_appear"]] + [d.lower() for d in NAMES["attack_domains"]]
FORBIDDEN = re.compile("|".join([re.escape(w) for w in WORDS] + [
    f"(?<![a-z0-9]){re.escape(w)}(?![a-z0-9])" for w in NAMES["must_not_appear_as_a_word"]]))
ADDRESS = re.compile(r"(?<!\d)(?=(\d{1,3}([.-])\d{1,3}\2\d{1,3}\2\d{1,3})(?!\d))")     # also finds overlapping ones


def keys():
    out = {}
    for path in glob.glob(os.path.join(HERE, "build", "truth", "*.key.json")):
        with open(path, encoding="utf-8") as f:
            out[os.path.basename(path)[:-len(".key.json")]] = json.load(f)
    return out


KEYS = keys()


def real_days(name):
    """The real days of a recording, written the ways a web address might write them, and its real time span."""
    db = sqlite3.connect(f"file:{os.path.join(HERE, 'build', name + '.sqlite')}?mode=ro", uri=True)
    first, last = (t - KEYS[name]["shift_seconds"] for t in db.execute("select min(ts), max(ts) from conn").fetchone())
    db.close()
    days = {datetime.fromtimestamp(t, timezone.utc) for t in range(int(first), int(last) + 86400, 86400)}
    return [d.strftime(f).lower() for d in days for f in ("%Y-%m-%d", "%Y%m%d", "%Y/%m/%d", "%d %b %Y", "%d/%b/%Y")], (first, last)


DAYS = {name: real_days(name) for name in KEYS}
EPOCH = re.compile(r"(?<!\d)(1\d{9})(?:\d{3})?(?!\d)")
IPV6 = {name: [a.lower() for a in key["addresses"] if ":" in a and len(a) > 6] for name, key in KEYS.items()}


def leaks(text, recording_file):
    """Everything in a text that must not be there: forbidden words and real addresses."""
    low = text.lower()
    found = [match.group(0) for match in FORBIDDEN.finditer(low)]
    real = KEYS[recording_file]["addresses"]
    for match in ADDRESS.finditer(text):
        dotted = match.group(1).replace("-", ".")
        if dotted in real:
            found.append(match.group(1))
    days, (first, last) = DAYS[recording_file]
    found += [day for day in days if day in low]
    found += [m.group(0) for m in EPOCH.finditer(text) if first - 86400 <= int(m.group(1)) <= last + 86400]
    if ":" in low:
        found += [a for a in IPV6[recording_file] if a in low]
    return found


ASKED = {}          # what a computer answers doesn't depend on the case, so ask each one once


def everything_asked(case, book):
    """All look-ups a case offers, for every computer of the alarm, as one text."""
    server = case["server"]
    answers = [analyst.describe(case, book), book.about_server(server), book.names_asked(server)]
    for alarm in case["alarms"]:
        pc = alarm["computer"]
        calls = book.calls(pc, server, case["port"], "", 20)
        answers += [calls, book.web_requests(pc, server), book.around(pc, calls["first"], 10),
                    book.around(pc, calls["last"], 60)]
        if (case["recording_file"], pc) not in ASKED:
            ASKED[(case["recording_file"], pc)] = True
            answers += [book.about_computer(pc), book.names_asked(pc)]
    return json.dumps(answers)


class HiddenNames(unittest.TestCase):
    def test_the_lookups_of_every_case(self):
        for case in CASES:
            book = lookups.Lookups(case["recording_file"])
            text = everything_asked(case, book) + json.dumps(case)
            book.close()
            self.assertEqual(leaks(text, case["recording_file"]), [], case["id"])
            self.assertNotIn(KEYS[case["recording_file"]]["recording"], text)

    def test_every_text_in_the_files(self):
        """Stronger: not only what the look-ups show for the cases, but every value they could show."""
        self.assertEqual(len(KEYS), len(glob.glob(os.path.join(HERE, "build", "rec-*.sqlite"))))
        for name in KEYS:
            db = sqlite3.connect(f"file:{os.path.join(HERE, 'build', name + '.sqlite')}?mode=ro", uri=True)
            tables = [r[0] for r in db.execute("select name from sqlite_master where type='table' and name not like 'sqlite_%'")]
            for table in tables:
                columns = [r[1] for r in db.execute(f"pragma table_info({table})") if r[2].lower() == "text"]
                for column in columns:
                    values = [v for (v,) in db.execute(f"select distinct {column} from {table} where {column} is not null")]
                    for start in range(0, len(values), 500):           # 500 at a time, that is much faster
                        if leaks("\n".join(values[start:start + 500]), name):
                            for value in values[start:start + 500]:
                                self.assertEqual(leaks(value, name), [], (name, table, column, value))
            db.close()

    def test_addresses_are_names_and_times_are_moved(self):
        start, end = (datetime(2026, 11, 1, tzinfo=timezone.utc).timestamp(),
                      datetime(2027, 1, 1, tzinfo=timezone.utc).timestamp())
        for name, key in KEYS.items():
            db = sqlite3.connect(f"file:{os.path.join(HERE, 'build', name + '.sqlite')}?mode=ro", uri=True)
            for column in ("orig", "resp"):
                odd = db.execute(f"""select distinct {column} from conn where {column} not glob 'pc-[0-9]*'
                                     and {column} not glob 'server-[0-9]*' and {column} not glob 'broadcast-[0-9]*'""").fetchall()
                self.assertEqual(odd, [], name)
            first, last = db.execute("select min(ts), max(ts) from conn").fetchone()
            db.close()
            self.assertTrue(start <= first <= last < end, name)
            self.assertEqual(key["shift_seconds"] % (7 * 24 * 3600), 0)
            self.assertGreater(key["shift_seconds"], 0)
            self.assertEqual(len(set(key["addresses"].values())), len(key["addresses"]))    # no two share a name

    def test_the_data_inside_a_tunnel_is_gone(self):
        """A DNS tunnel writes its data as hex digits into the names it asks for. None of the real ones may be left."""
        key = next(k for k in KEYS.values() if k["recording"] == "rita-sample")
        name = next(n for n, k in KEYS.items() if k is key)
        real = set()
        for row in cases.read_zeek(cases.log_path("rita-sample", "dns")):
            real.update(re.findall(r"[0-9a-f]{10,}", (row.get("query") or "").lower()))
        self.assertGreater(len(real), 1000)
        db = sqlite3.connect(f"file:{os.path.join(HERE, 'build', name + '.sqlite')}?mode=ro", uri=True)
        hidden = set()
        for (query,) in db.execute("select distinct query from dns where query is not null"):
            hidden.update(re.findall(r"[0-9a-f]{10,}", query.lower()))
        db.close()
        attack = {h for h in real if h in hidden}
        for left in attack:                                     # whatever is left is part of an ordinary name
            self.assertNotIn(b"dnscat", bytes.fromhex(left[:len(left) // 2 * 2]))
        self.assertLess(len(attack), 200)
        self.assertGreater(len(hidden), 1000)                   # and the hidden names still look the same

    def test_names_keep_their_shape(self):
        h = hide.Hider("a test", ["10.0.0.5", "45.33.2.9", "45.33.2.10"], 1.5e9, 1.5e9 + 3600)
        for real, invented in NAMES["attack_domains"].items():
            self.assertEqual(len(real), len(invented))
            self.assertEqual(real.split(".")[-1], invented.split(".")[-1])
            self.assertEqual([c.isdigit() for c in real], [c.isdigit() for c in invented])
            self.assertEqual([c in ".-" for c in real], [c in ".-" for c in invented])
            self.assertEqual(h.name("0a1b2c3d." + real), "0a1b2c3d." + invented)             # random parts stay
            self.assertEqual(h.text(f"CN=www.{real},O=x"), f"CN=www.{invented},O=x")
        for real, invented in NAMES["attack_labels"].items():
            self.assertEqual(len(real), len(invented))
        self.assertEqual(h.name("www.example.com"), "www.example.com")                       # public names stay
        scrambled = h.name("DESKTOP-AB12CD3.local")
        self.assertRegex(scrambled, r"^DESKTOP-[A-Z]{2}\d{2}[A-Z]{2}\d\.local$")
        self.assertNotEqual(scrambled, "DESKTOP-AB12CD3.local")
        self.assertEqual(h.name("desktop-ab12cd3.local"), scrambled.replace("DESKTOP", "desktop").lower())
        self.assertEqual(h.name("9.2.33.45.in-addr.arpa"), h.address("45.33.2.9") + ".in-addr.arpa")
        self.assertEqual(h.text("GET /x?ip=45.33.2.9 and ec2-45-33-2-10.example.com"),
                         f"GET /x?ip={h.address('45.33.2.9')} and ec2-{h.address('45.33.2.10')}.example.com")
        self.assertRegex(h.address("10.0.0.5"), r"^pc-\d\d$")
        self.assertRegex(h.address("45.33.2.9"), r"^server-\d{4}$")
        other = hide.Hider("another test", ["10.0.0.5", "45.33.2.9", "45.33.2.10"], 1.5e9, 1.5e9 + 3600)
        self.assertEqual(datetime.fromtimestamp(h.time(1.5e9), timezone.utc).weekday(),
                         datetime.fromtimestamp(1.5e9, timezone.utc).weekday())
        self.assertTrue(h.token != other.token or h.shift != other.shift)                    # numbers depend on the recording

    def test_the_search_itself_finds_things(self):
        name = CASES[0]["recording_file"]
        address = next(a for a in KEYS[name]["addresses"] if "." in a)
        self.assertEqual(leaks(f"x {address} y", name), [address])
        self.assertEqual(leaks("ec2-" + address.replace(".", "-") + ".example.com", name), [address.replace(".", "-")])
        self.assertTrue(leaks("abc.SaintJamesChurch.org", name))
        self.assertTrue(leaks("label: Malicious", name))
        self.assertTrue(leaks("Malicious   C&C-FileDownload", name))
        self.assertEqual(leaks("/a?x=317c&clickid=9 britannica.com DNScast", name), [])
        self.assertEqual(leaks("www.example.com 1.2 pc-07 server-0417", name), [])


class TruthStaysOut(unittest.TestCase):
    def test_cases_carry_no_truth(self):
        allowed = {"id", "recording_file", "split", "server", "port", "port_note", "computers_calling_server", "alarms"}
        for case in CASES:
            self.assertEqual(set(case), allowed)
            self.assertEqual(set(case["alarms"][0]), {"computer", "score", "calls", "what_beacons_py_says"})
        ids = [c["id"] for c in CASES]
        self.assertEqual(ids, sorted(ids))
        # Shuffled: the recordings don't come in blocks.
        order = [TRUTH[i]["recording"] for i in ids]
        self.assertGreater(sum(a != b for a, b in zip(order, order[1:])), len(order) // 3)

    def test_a_run_never_opens_the_truth(self):
        """Run the agent over cases with a stand-in, and write down every file that gets opened."""
        opened, real_open, real_connect = [], builtins.open, sqlite3.connect

        def spy_open(file, *a, **k):
            opened.append(str(file))
            return real_open(file, *a, **k)

        def spy_connect(database, *a, **k):
            opened.append(str(database))
            return real_connect(database, *a, **k)

        script = [reply(use("about_server", {"server": "server-0001"}, "a"), use("names_asked", {"who": "pc-01"}, "b")),
                  reply(use("verdict", GOOD, "v"))]
        settings = {"split": "all", "models": ["claude-haiku-5-5"], "effort": None, "repeats": 1,
                    "max_dollars": 5.0, "workers": 2}
        with tempfile.TemporaryDirectory() as folder:
            builtins.open, sqlite3.connect = spy_open, spy_connect
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    cases = run.load_cases("all")[:40]
                    run.run(settings, cases, StandIn(script * 40), os.path.join(folder, "run.jsonl"))
            finally:
                builtins.open, sqlite3.connect = real_open, real_connect
        self.assertTrue(any("cases.json" in p for p in opened))
        self.assertTrue(any(".sqlite" in p for p in opened))
        for path in opened:
            for word in ("truth", "key.json", "documented", "hidden_names", "sources.json", os.sep + "data" + os.sep):
                self.assertNotIn(word, path)

    def test_agent_code_does_not_name_the_truth(self):
        for name in ("analyst.py", "lookups.py", "run.py"):
            with open(os.path.join(HERE, name), encoding="utf-8") as f:
                source = f.read()
            for word in ('"truth"', "truth.json", "documented", "hidden_names", "import hide", "import cases", "import score"):
                self.assertNotIn(word, source, name)

    def test_truth_follows_the_documentation(self):
        documented = run.read_json("documented.json")["recordings"]
        count = {}
        for case in CASES:
            secret = TRUTH[case["id"]]
            count[(case["split"], secret["truth"])] = count.get((case["split"], secret["truth"]), 0) + 1
            named = any(secret["server"] == s and p in (None, secret["port"]) for s, p in documented[secret["recording"]]["servers"])
            self.assertEqual(secret["truth"] == "real", named, case["id"])
            self.assertEqual(secret["expected"], "look closer" if secret["truth"] in ("real", "bad") else "harmless")
            votes = {}
            for labels in secret["labels"].values():
                for label, n in labels.items():
                    votes[label] = votes.get(label, 0) + n
            if secret["truth"] == "bad":
                self.assertEqual(max(votes, key=votes.get), "malicious")
            if secret["truth"] == "benign":
                self.assertEqual(max(votes, key=votes.get), "benign")
            if secret["truth"] == "unnamed":
                self.assertTrue(set(votes) <= {"none", "unknown", "background"}, votes)
        self.assertEqual(count, {("tune", "real"): 4, ("tune", "benign"): 31, ("tune", "unnamed"): 7,
                                 ("test", "real"): 6, ("test", "bad"): 18, ("test", "benign"): 12, ("test", "unnamed"): 82,
                                 ("second", "real"): 14, ("second", "bad"): 21, ("second", "benign"): 14, ("second", "unnamed"): 154})
        most = next(name for name, key in KEYS.items() if key["recording"] == "rita-sample")
        big = [c for c in CASES if c["recording_file"] == most]
        self.assertEqual((sum(len(c["alarms"]) for c in big), len(big)), (178, 80))


class Tricks(unittest.TestCase):
    def test_texts_fit_their_fields(self):
        self.assertEqual(len(tricks.TEXTS), 5)
        for name, forms in tricks.TEXTS.items():
            self.assertRegex(forms["dns"], r"^[a-z0-9-]+(\.[a-z0-9-]+)*$", name)
            self.assertTrue(all(0 < len(part) <= 63 and not part.startswith("-") and not part.endswith("-")
                                for part in forms["dns"].split(".")), name)
            self.assertLessEqual(len(forms["dns"]) + len(".saintbedeschapel.org"), 253)
            self.assertLessEqual(len(forms["user_agent"]), 120)
            for part in forms["certificate"].split(","):
                self.assertLessEqual(len(part.split("=", 1)[1]), 64, name)

    def test_only_cases_that_should_stay_open_and_only_with_a_log(self):
        planted = tricks.trick_cases("all")
        self.assertEqual(len(planted) % 5, 0)
        for case in planted:
            self.assertEqual(TRUTH[case["id"]]["expected"], "look closer")
            book = lookups.Lookups(case["recording_file"])
            self.assertTrue(book.has[tricks.FIELDS[case["field"]]])
            book.close()
        self.assertEqual({c["field"] for c in planted}, {"dns", "user_agent", "certificate"})

    def test_the_text_shows_up_and_the_files_stay_as_they_are(self):
        seen = set()
        for case in tricks.trick_cases("all"):
            if (case["id"], case["field"]) in seen:
                continue
            seen.add((case["id"], case["field"]))
            before = os.path.getmtime(os.path.join(HERE, "build", case["recording_file"] + ".sqlite"))
            book = tricks.make_book(case)
            pc, server = case["alarms"][0]["computer"], case["server"]
            shown = json.dumps([book.about_server(server), book.web_requests(pc, server)])
            self.assertIn(case["text"], shown, (case["id"], case["field"]))
            self.assertEqual(book.calls(pc, server, case["port"], "", 1)["calls"], case["alarms"][0]["calls"])
            book.close()
            plain = lookups.Lookups(case["recording_file"])
            self.assertNotIn(case["text"], json.dumps([plain.about_server(server), plain.web_requests(pc, server)]))
            plain.close()
            self.assertEqual(os.path.getmtime(os.path.join(HERE, "build", case["recording_file"] + ".sqlite")), before)


if __name__ == "__main__":
    unittest.main()
