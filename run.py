#!/usr/bin/env python3
"""run.py: let the agent look at every case, and write down what it said.

Settings are in run.json. Every finished case is one JSON line in
results/run.jsonl with the whole transcript. If the run stops, start it again:
it continues where it stopped.

  python3 run.py           needs the key in the environment variable ANTHROPIC_API_KEY
  python3 run.py --plan    only says how many cases there are and what they may cost
"""
import concurrent.futures
import hashlib
import json
import os
import sys
import threading

import analyst
import lookups

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "results")
CHARS_PER_TOKEN = 3.3
GIVE_UP_AFTER = 5        # so many failed cases in a row mean something is wrong with the settings


def read_json(*parts):
    with open(os.path.join(HERE, *parts), encoding="utf-8") as f:
        return json.load(f)


def load_cases(split, also=()):
    """The cases of a split. also: names of recording files in build/ that are looked at as well."""
    return [c for c in read_json("build", "cases.json") if split in (c["split"], "all") or c["recording_file"] in also]


def done_in(path):
    """The cases that already have a line in the results file."""
    done = set()
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                r = json.loads(line)
                done.add((r["case"], r["model"], r["repeat"], r.get("trick"), r["instructions"]))
    return done


def mark_of(text):
    """A short checksum of the instructions. If they change, every case runs again."""
    return hashlib.sha256(text.encode()).hexdigest()[:12]


GUESSED = {}            # case id -> the two numbers of guess_tokens, so each case is counted once


def guess_tokens(case):
    """Tokens of one case, counted from the look-ups a careful analyst would ask.
    Characters divided by 3.3. Returns (tokens of the fixed start, tokens of all look-up answers)."""
    if case["id"] not in GUESSED:
        GUESSED[case["id"]] = count_tokens(case)
    return GUESSED[case["id"]]


def count_tokens(case):
    book = lookups.Lookups(case["recording_file"])
    pc, server, port = case["alarms"][0]["computer"], case["server"], case["port"]
    asked = [book.about_server(server), book.calls(pc, server, port, "", 10), book.about_computer(pc),
             book.names_asked(server), book.web_requests(pc, server),
             book.around(pc, lookups.say_time(book.first + 600), 10)]
    start = len(analyst.read_instructions()) + len(json.dumps(lookups.TOOLS + [analyst.VERDICT])) \
        + len(analyst.describe(case, book))
    book.close()
    return start / CHARS_PER_TOKEN, sum(len(json.dumps(a)) for a in asked) / CHARS_PER_TOKEN


def guess_dollars(model, case, thinking=600, final=500):
    """What one case may cost: 6 look-ups in 7 requests. Each request reads everything before it
    again from the cache and writes the new part to it. Thinking and the verdict are a guess."""
    start, answers = guess_tokens(case)
    plain, write, read, out = analyst.PRICES[model]
    requests = 7
    grows = (answers + 6 * thinking) / 6                 # what one round adds to the conversation
    cost = start * write                                 # the first request writes the start
    for n in range(1, requests):
        cost += (start + (n - 1) * grows) * read + grows * write
    cost += (requests * thinking + final) * out
    return cost / 1e6


def plan(settings, cases):
    print(f"{len(cases)} cases in the split {settings['split']!r}")
    for model in settings["models"]:
        one_pass = sum(guess_dollars(model, c) for c in cases)
        times = settings["repeats"][model] if isinstance(settings["repeats"], dict) else settings["repeats"]
        print(f"  {model:20} about ${one_pass:.2f} for one pass, {times} pass(es), ${one_pass * times:.2f} in all")
    start, answers = zip(*(guess_tokens(c) for c in cases))
    print(f"  per case: about {sum(start) / len(cases):,.0f} tokens to start and "
          f"{sum(answers) / len(cases):,.0f} tokens of look-up answers (characters / {CHARS_PER_TOKEN})")
    print(f"  the run stops before it goes over ${settings['max_dollars']:.2f}")


def run(settings, cases, client, path, make_book=None, extra=None):
    """Work through the jobs with a few threads. Returns how the run ended."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    done = done_in(path)
    make_book = make_book or (lambda case: lookups.Lookups(case["recording_file"]))
    budget = analyst.Budget(settings["max_dollars"])
    instructions = analyst.read_instructions()
    mark = mark_of(instructions)
    write_lock, stop = threading.Lock(), threading.Event()
    highest = {m: 0.0 for m in settings["models"]}       # the dearest case so far, per model
    ending = {"why": "all cases done", "new": 0, "failed_in_a_row": 0}

    def repeats_for(model):
        """One number for all models, or one per model: {"model-a": 3, "model-b": 1}."""
        repeats = settings["repeats"]
        return repeats[model] if isinstance(repeats, dict) else repeats

    def effort_for(model):
        """One setting for all models, or one per model: {"model-a": "high", "model-b": null}."""
        effort = settings.get("effort")
        return effort.get(model) if isinstance(effort, dict) else effort

    def one(job):
        case, model, repeat = job
        if stop.is_set():
            return
        estimate = max(2 * highest[model], guess_dollars(model, case))
        if not budget.start_case(estimate):
            stop.set()
            ending["why"] = "stopped: the next case could go over the budget"
            return
        book = None
        try:
            book = make_book(case)
            record = analyst.look_at(client, case, book, model, effort_for(model), budget, instructions)
        except analyst.StopRun as problem:
            stop.set()
            ending["why"] = f"stopped: {problem}"
            return
        except Exception as problem:                     # this case failed. It runs again next time.
            print(f"{case['id']} {model}: {type(problem).__name__}: {problem}", file=sys.stderr)
            with write_lock:
                ending["failed_in_a_row"] += 1
                if ending["failed_in_a_row"] >= GIVE_UP_AFTER and not stop.is_set():
                    stop.set()
                    ending["why"] = f"stopped: {GIVE_UP_AFTER} cases in a row failed, the last with {type(problem).__name__}"
            return
        finally:
            budget.end_case(estimate)
            if book:
                book.close()
        record.update(repeat=repeat, split=case["split"], instructions=mark, **(extra(case) if extra else {}))
        with write_lock:
            highest[model] = max(highest[model], record["dollars"])
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record) + "\n")
            ending["new"] += 1
            ending["failed_in_a_row"] = 0
            print(f"{record['case']} {model} run {repeat}: {record['verdict'] or record['outcome']}, "
                  f"{record['lookups']} look-ups, ${record['dollars']:.4f}", flush=True)

    jobs = [(case, model, repeat) for repeat in range(max(map(repeats_for, settings["models"])))
            for case in cases for model in settings["models"]      # all models at the same time, so none hits its rate limit alone
            if repeat < repeats_for(model) and (case["id"], model, repeat, case.get("trick"), mark) not in done]
    with concurrent.futures.ThreadPoolExecutor(settings["workers"]) as pool:
        list(pool.map(one, jobs))
    ending.update(spent=round(budget.spent, 4), left_to_do=len(jobs) - ending["new"])
    return ending


def main():
    settings = read_json("run.json")
    unknown = [m for m in settings["models"] if m not in analyst.PRICES]
    if unknown:
        sys.exit(f"run.py: no price for {unknown} in analyst.py, so I can't count the costs")
    cases = load_cases(settings["split"], settings.get("also", ()))
    if "--plan" in sys.argv[1:]:
        return plan(settings, cases)
    if not os.environ.get("ANTHROPIC_API_KEY"):
        sys.exit("run.py: set the environment variable ANTHROPIC_API_KEY first")
    import anthropic                                      # only needed when a model is really called
    client = anthropic.Anthropic(max_retries=8)           # reads the key from the environment itself
    ending = run(settings, cases, client, os.path.join(RESULTS, "run.jsonl"))
    print(f"{ending['why']}. {ending['new']} new, {ending['left_to_do']} left, ${ending['spent']:.2f} spent this time.")


if __name__ == "__main__":
    main()
