#!/usr/bin/env python3
"""break_it.py: break the code on purpose and see that a test notices.

A test that can't fail proves nothing. So for the most important tests, this
script makes a copy of the folder, changes one line in the copy the way a bug
would, and runs the test there. The test must fail. The real files are never
touched.

Usage:  python3 break_it.py        (takes a few minutes: four of the breaks need a fresh build)
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))

# (file, the line as it is, the line with the bug, the test that must fail, needs a fresh build?)
BREAKS = [
    ("analyst.py", '"tool_use_id": use.id}', '"tool_use_id": "t1"}',
     "test_analyst.Loop.test_parallel_calls_go_back_in_one_message", False),
    ("analyst.py", "MAX_LOOKUPS = 12", "MAX_LOOKUPS = 13", "test_analyst.Loop.test_at_most_12_lookups", False),
    ("analyst.py", "            if record[\"lookups\"] >= MAX_LOOKUPS:           #", "            if record[\"lookups\"] >= MAX_LOOKUPS:\n                tools = [VERDICT]  #",
     "test_analyst.Loop.test_at_most_12_lookups", False),
    ("analyst.py", 'result.update(content=f"{type(problem).__name__}: {problem}", is_error=True)',
     'result.update(content=f"{type(problem).__name__}: {problem}")',
     "test_analyst.Loop.test_a_failing_lookup_goes_back_as_an_error", False),
    ("analyst.py", "            if asked_again:\n                return finish()", "            if False:\n                return finish()",
     "test_analyst.Loop.test_no_verdict_is_asked_once_more", False),
    ("analyst.py", "        if budget and budget.used_up():", "        if False:",
     "test_analyst.Money.test_budget_used_up_stops_inside_a_case", False),
    ("analyst.py", "    return limit_hit or \"credit balance is too low\" in text", "    return False",
     "test_analyst.Run.test_429_spend_limit_ends_the_run_and_keeps_results", False),
    ("analyst.py", "+ tokens[\"cache_read_input_tokens\"] * read", "+ tokens[\"cache_read_input_tokens\"] * write",
     "test_analyst.Money.test_costs_come_from_usage", False),
    ("analyst.py", "            if self.spent + self.held + estimate > self.limit:", "            if self.spent + estimate > self.limit:",
     "test_analyst.Money.test_budget_holds_money_for_running_cases", False),
    ("run.py", "    return [c for c in read_json(\"build\", \"cases.json\")",
     "    read_json(\"build\", \"truth\", \"truth.json\")\n    return [c for c in read_json(\"build\", \"cases.json\")",
     "test_hidden.TruthStaysOut.test_a_run_never_opens_the_truth", False),
    ("lookups.py", "sum(sent), sum(received) from conn where resp=?\", server)[0]",
     "sum(received), sum(sent) from conn where resp=?\", server)[0]", "test_lookups.AgainstTheRawLogs.test_every_real_case", False),
    ("lookups.py", "        left_out[longest] = left_out.get(longest, 0) + 1", "        pass",
     "test_lookups.Shape.test_fit_counts_what_it_drops", False),
    ("lookups.py", "where orig=? and resp=? and port=? order by ts", "where orig=? and resp=? and port>=? order by ts",
     "test_lookups.AgainstTheRawLogs", False),
    ("score.py", '        n["still open"] += verdict != "harmless"', '        n["still open"] += verdict == "look closer"',
     "test_score.Counting.test_one_row", False),
    ("score.py", 'if t["truth"] != "unnamed" and r["verdict"]', 'if r["verdict"]',
     "test_score.Counting.test_report_lists_mistakes_but_not_unnamed_cases", False),
    ("analyst.py", 'not 50 <= answer["how_sure"] <= 100', 'not 0 <= answer["how_sure"] <= 100',
     "test_analyst.Loop.test_how_sure_starts_at_50", False),
    ("analyst.py", "        answer[field] = text.strip()", "        pass",
     "test_analyst.Loop.test_a_field_glued_to_another_one_is_cut_off", False),
    ("score.py", " - {(c[\"server\"], c[\"port\"])}", " - set()", "test_score.Counting.test_servers_named_besides_the_alarm", False),
    ("score.py", "if any(server == s and p in (None, port) for s, p in servers[\"controllers\"]):",
     "if any(server == s for s, p in servers[\"controllers\"]):", "test_score.Counting.test_servers_named_besides_the_alarm", False),
    ("run.py", "            if repeat < repeats_for(model) and ", "            if ",
     "test_analyst.Run.test_repeats_for_all_models_or_one_number_each", False),
    ("hide.py", '        self.domains = {k.lower(): v for k, v in names["attack_domains"].items()}', "        self.domains = {}",
     "test_hidden.HiddenNames", True),
    ("hide.py", "            return self.token.get(real, match.group(0))    # only addresses of this recording",
     "            return match.group(0)", "test_hidden.HiddenNames.test_every_text_in_the_files", True),
    ("hide.py", "        text = DAY_WORDS.sub(day_words, STAMP.sub(day, DAY.sub(day, EPOCH.sub(epoch, text))))", "        pass",
     "test_hidden.HiddenNames.test_every_text_in_the_files", True),
    ("cases.py", '        case = {"recording_file": name,', '        case = {"recording": recording, "recording_file": name,',
     "test_hidden", True),
]


def run_test(folder, test):
    done = subprocess.run([sys.executable, "-m", "unittest", test], cwd=folder,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return done.returncode == 0


def copy_of_folder(target, with_build):
    for name in os.listdir(HERE):
        if name.endswith((".py", ".json", ".md")):
            shutil.copy(os.path.join(HERE, name), target)
    os.symlink(os.path.join(HERE, "data"), os.path.join(target, "data"))
    if with_build:
        os.symlink(os.path.join(HERE, "build"), os.path.join(target, "build"))


def main():
    missed = 0
    for file, good, bad, test, fresh_build in BREAKS:
        with tempfile.TemporaryDirectory() as folder:
            copy_of_folder(folder, with_build=not fresh_build)
            path = os.path.join(folder, file)
            with open(path, encoding="utf-8") as f:
                source = f.read()
            if source.count(good) != 1:
                sys.exit(f"break_it.py: the line to break isn't in {file} exactly once:\n{good}")
            with open(path, "w", encoding="utf-8") as f:
                f.write(source.replace(good, bad))
            if fresh_build:
                subprocess.run([sys.executable, "cases.py"], cwd=folder, stdout=subprocess.DEVNULL, check=True)
            noticed = not run_test(folder, test)
        missed += not noticed
        print(f"{'noticed' if noticed else 'MISSED '}  {file}: {bad.strip().splitlines()[0][:60]:60}  {test}", flush=True)
    passes = all(run_test(HERE, test) for test in sorted({b[3] for b in BREAKS}))
    print(f"\n{len(BREAKS) - missed} of {len(BREAKS)} breaks noticed. Without a break, the same tests "
          f"{'all pass' if passes else 'DO NOT ALL PASS'}.")
    sys.exit(1 if missed or not passes else 0)


if __name__ == "__main__":
    main()
