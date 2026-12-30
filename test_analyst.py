"""Tests of the agent's loop, the budget and run.py. No model is called:
a stand-in plays the client and gives the replies each test wrote down."""
import contextlib
import copy
import io
import json
import os
import tempfile
import unittest
from types import SimpleNamespace

import analyst
import lookups
import run

CASES = {c["id"]: c for c in run.read_json("build", "cases.json")}
CASE = next(c for c in CASES.values() if c["split"] == "tune" and c["port"] == 80)
PC, SERVER, PORT = CASE["alarms"][0]["computer"], CASE["server"], CASE["port"]
GOOD = {"verdict": "look closer", "how_sure": 80, "what_it_is": "x", "reasons": [], "against": "x",
        "cannot_know": "x", "next_step": "x", "also_worrying": []}


def use(name, arguments, id):
    return SimpleNamespace(type="tool_use", id=id, name=name, input=arguments)


def say(words):
    return SimpleNamespace(type="text", text=words)


def reply(*blocks, stop="tool_use", tokens=(1000, 0, 0, 100)):
    usage = SimpleNamespace(input_tokens=tokens[0], cache_creation_input_tokens=tokens[1],
                            cache_read_input_tokens=tokens[2], output_tokens=tokens[3])
    return SimpleNamespace(content=list(blocks), stop_reason=stop, usage=usage)


class StandIn:
    """Plays client.messages.create. Gives the scripted replies in order and remembers every request."""

    def __init__(self, script):
        self.script, self.requests = list(script), []
        self.messages = self

    def create(self, **request):
        self.requests.append({**request, "messages": copy.copy(request["messages"]), "tools": list(request["tools"])})
        step = self.script.pop(0) if len(self.script) > 1 else self.script[0]     # the last one repeats
        if isinstance(step, Exception):
            raise step
        return step(request) if callable(step) else step


def look(script, budget=None, effort="medium"):
    client = StandIn(script)
    book = lookups.Lookups(CASE["recording_file"])
    try:
        return analyst.look_at(client, CASE, book, "claude-sonnet-5-6", effort, budget), client
    finally:
        book.close()


def results_of(request):
    """The tool_result blocks of the last message of a request."""
    return [b for b in request["messages"][-1]["content"] if b["type"] == "tool_result"]


class Loop(unittest.TestCase):
    def test_one_call_then_verdict(self):
        first = reply(use("about_server", {"server": SERVER}, "t1"))
        record, client = look([first, reply(use("verdict", GOOD, "t2"))])
        self.assertEqual((record["outcome"], record["verdict"], record["lookups"], record["requests"]),
                         ("verdict", "look closer", 1, 2))
        second = client.requests[1]
        self.assertIs(second["messages"][1]["content"][0], first.content[0])       # the reply goes back unchanged
        self.assertEqual(second["messages"][1]["role"], "assistant")
        result, = results_of(second)
        self.assertEqual(result["tool_use_id"], "t1")
        book = lookups.Lookups(CASE["recording_file"])
        self.addCleanup(book.close)
        self.assertEqual(json.loads(result["content"]), book.about_server(SERVER))
        self.assertNotIn("is_error", result)

    def test_what_is_sent(self):
        _, client = look([reply(use("verdict", GOOD, "t1"))])
        request = client.requests[0]
        self.assertEqual(request["model"], "claude-sonnet-5-6")
        self.assertEqual(request["max_tokens"], 16000)
        self.assertEqual(request["cache_control"], {"type": "ephemeral"})
        self.assertEqual(request["output_config"], {"effort": "medium"})
        self.assertEqual(request["system"], analyst.read_instructions())
        self.assertNotIn("tool_choice", request)                     # never forced: thinking models refuse that
        self.assertNotIn("thinking", request)
        self.assertEqual([t["name"] for t in request["tools"]], lookups.NAMES + ["verdict"])
        for tool in request["tools"]:
            self.assertIs(tool["strict"], True)
            self.assertIs(tool["input_schema"]["additionalProperties"], False)
            self.assertEqual(tool["input_schema"]["required"], list(tool["input_schema"]["properties"]))
        self.assertIn(SERVER, request["messages"][0]["content"])

    def test_no_effort_setting(self):
        _, client = look([reply(use("verdict", GOOD, "t1"))], effort=None)
        self.assertNotIn("output_config", client.requests[0])

    def test_parallel_calls_go_back_in_one_message(self):
        three = reply(use("about_server", {"server": SERVER}, "a"), say("and"),
                      use("about_computer", {"pc": PC}, "b"),
                      use("calls", {"pc": PC, "server": SERVER, "port": PORT, "start": "", "how_many": 3}, "c"))
        record, client = look([three, reply(use("verdict", GOOD, "v"))])
        self.assertEqual(record["lookups"], 3)
        self.assertEqual(len(client.requests), 2)
        self.assertEqual([r["tool_use_id"] for r in results_of(client.requests[1])], ["a", "b", "c"])
        self.assertEqual(len(client.requests[1]["messages"]), 3)     # alarm, reply, one message with all results

    def test_a_failing_lookup_goes_back_as_an_error(self):
        bad = reply(use("about_computer", {"pc": "pc-does-not-exist"}, "x"), use("about_server", {"server": SERVER}, "y"))
        record, client = look([bad, reply(use("verdict", GOOD, "v"))])
        wrong, fine = results_of(client.requests[1])
        self.assertIs(wrong["is_error"], True)
        self.assertIn("pc-does-not-exist", wrong["content"])
        self.assertNotIn("is_error", fine)
        self.assertEqual(record["outcome"], "verdict")

    def test_no_verdict_is_asked_once_more(self):
        record, client = look([reply(say("I think it is fine."), stop="end_turn")])
        self.assertEqual((record["outcome"], record["verdict"], record["requests"]), ("no verdict", None, 2))
        self.assertIn("verdict", client.requests[1]["messages"][-1]["content"][-1]["text"])

    def test_verdict_after_being_asked(self):
        record, _ = look([reply(say("Hm."), stop="end_turn"), reply(use("verdict", GOOD, "v"))])
        self.assertEqual((record["outcome"], record["requests"]), ("verdict", 2))

    def test_max_tokens_in_the_middle_of_a_call(self):
        cut = reply(use("about_server", {}, "half"), stop="max_tokens")
        record, client = look([cut, reply(use("verdict", GOOD, "v"))])
        result, = results_of(client.requests[1])                     # the half call still gets its result
        self.assertEqual((result["tool_use_id"], result["is_error"]), ("half", True))
        self.assertEqual((record["outcome"], record["lookups"]), ("verdict", 0))
        record, _ = look([cut])
        self.assertEqual((record["outcome"], record["requests"]), ("no verdict", 2))

    def test_refusal(self):
        record, client = look([reply(stop="refusal")])
        self.assertEqual((record["outcome"], record["requests"]), ("no verdict", 2))
        self.assertEqual([m["role"] for m in client.requests[1]["messages"]], ["user", "user"])   # no empty reply

    def test_a_wrong_verdict_is_sent_back(self):
        record, client = look([reply(use("verdict", {**GOOD, "verdict": "fine"}, "w")), reply(use("verdict", GOOD, "v"))])
        self.assertIs(results_of(client.requests[1])[0]["is_error"], True)
        self.assertEqual(record["verdict"], "look closer")

    def test_how_sure_starts_at_50(self):
        record, client = look([reply(use("verdict", {**GOOD, "how_sure": 35}, "w")), reply(use("verdict", GOOD, "v"))])
        self.assertIn("coin toss", results_of(client.requests[1])[0]["content"])
        self.assertEqual(record["how_sure"], 80)

    def test_a_field_glued_to_another_one_is_cut_off(self):
        glued = {**GOOD, "cannot_know": 'The sizes.</cannot_know>\n<parameter name="next_step">Find the process.'}
        record, _ = look([reply(use("verdict", glued, "v"))])
        self.assertEqual((record["cannot_know"], record["next_step"]), ("The sizes.", "Find the process."))
        record, _ = look([reply(use("verdict", {**glued, "next_step": "Ask the owner."}, "v"))])
        self.assertEqual((record["cannot_know"], record["next_step"]), ("The sizes.", "Ask the owner."))

    def test_at_most_12_lookups(self):
        numbers = iter(range(100))
        record, client = look([lambda request: reply(use("about_server", {"server": SERVER}, f"t{next(numbers)}"))])
        self.assertEqual(record["lookups"], 12)
        self.assertEqual(record["outcome"], "no verdict")
        thirteenth = client.requests[12]
        self.assertIn("last look-up", results_of(thirteenth)[-1]["content"])
        for request in client.requests:                                          # another list would break the conversation
            self.assertEqual(request["tools"], client.requests[0]["tools"])
        self.assertIs(results_of(client.requests[13])[0]["is_error"], True)       # a 13th look-up isn't run
        self.assertLessEqual(record["requests"], 18)

    def test_13_lookups_in_one_reply(self):
        many = reply(*[use("about_server", {"server": SERVER}, f"t{n}") for n in range(13)])
        record, client = look([many, reply(use("verdict", GOOD, "v"))])
        self.assertEqual(record["lookups"], 12)
        self.assertEqual(len(results_of(client.requests[1])), 13)
        self.assertEqual(client.requests[1]["tools"], client.requests[0]["tools"])
        self.assertIn("last look-up", results_of(client.requests[1])[-1]["content"])

    def test_transcript_is_plain_json(self):
        record, _ = look([reply(use("about_server", {"server": SERVER}, "t1")), reply(use("verdict", GOOD, "t2"))])
        again = json.loads(json.dumps(record))
        self.assertEqual([m["role"] for m in again["transcript"]], ["user", "assistant", "user", "assistant", "user"])


class Money(unittest.TestCase):
    def test_prices(self):
        tokens = {"input_tokens": 1_000_000, "cache_creation_input_tokens": 1_000_000,
                  "cache_read_input_tokens": 1_000_000, "output_tokens": 1_000_000}
        self.assertAlmostEqual(analyst.dollars("claude-opus-5-6", tokens), 4 + 5 + 0.20 + 20)
        self.assertAlmostEqual(analyst.dollars("claude-sonnet-5-6", tokens), 2 + 2.50 + 0.10 + 10)
        self.assertAlmostEqual(analyst.dollars("claude-fable-5-2", tokens), 8 + 10 + 0.20 + 40)
        self.assertAlmostEqual(analyst.dollars("claude-haiku-5-5", tokens), 5 * (0.10 + 0.125 + 0.01 + 0.50))
        small = {**tokens, "input_tokens": 50_000, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 50_000}
        self.assertAlmostEqual(analyst.dollars("claude-haiku-5-5", small), 0.05 * 0.10 + 0.05 * 0.01 + 0.50)

    def test_costs_come_from_usage(self):
        record, _ = look([reply(use("about_server", {"server": SERVER}, "a"), tokens=(100, 2000, 0, 50)),
                          reply(use("verdict", GOOD, "v"), tokens=(10, 300, 2000, 40))])
        self.assertEqual(record["tokens"], {"input_tokens": 110, "cache_creation_input_tokens": 2300,
                                            "cache_read_input_tokens": 2000, "output_tokens": 90})
        self.assertAlmostEqual(record["dollars"], (110 * 2 + 2300 * 2.5 + 2000 * 0.1 + 90 * 10) / 1e6, places=6)

    def test_missing_usage_numbers_count_as_zero(self):
        self.assertEqual(analyst.tokens_of(SimpleNamespace(input_tokens=5, cache_read_input_tokens=None))["input_tokens"], 5)
        self.assertEqual(sum(analyst.tokens_of(SimpleNamespace()).values()), 0)

    def test_budget_used_up_stops_inside_a_case(self):
        budget = analyst.Budget(0.001)
        with self.assertRaises(analyst.StopRun):
            look([reply(use("about_server", {"server": SERVER}, "a"), tokens=(1000, 0, 0, 1000))], budget)
        self.assertGreater(budget.spent, 0.001)

    def test_budget_holds_money_for_running_cases(self):
        budget = analyst.Budget(1.0)
        self.assertTrue(budget.start_case(0.6))
        self.assertFalse(budget.start_case(0.6))        # two of them could go over
        budget.end_case(0.6)
        budget.add(0.5)
        self.assertFalse(budget.start_case(0.6))
        self.assertTrue(budget.start_case(0.4))

    def test_the_two_errors_that_stop_a_run(self):
        limit = Exception("Error code: 429")
        limit.status_code, limit.body = 429, {"error": {"type": "rate_limit_error", "code": "enforced_spend_limit_reached"}}
        credit = Exception("Your credit balance is too low to access the Anthropic API.")
        busy = Exception("Error code: 429 rate limit")
        busy.status_code = 429
        self.assertTrue(analyst.out_of_money(limit))
        self.assertTrue(analyst.out_of_money(credit))
        self.assertFalse(analyst.out_of_money(busy))
        with self.assertRaises(analyst.StopRun):
            look([limit])
        with self.assertRaises(Exception) as other:
            look([busy])
        self.assertNotIsInstance(other.exception, analyst.StopRun)


class Run(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path = os.path.join(self.folder.name, "run.jsonl")
        self.cases = [c for c in CASES.values() if c["split"] == "tune"][:6]
        self.settings = {"split": "tune", "models": ["claude-haiku-5-5"], "effort": None, "repeats": 1,
                         "max_dollars": 5.0, "workers": 1}

    def go(self, script, **changes):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            ending = run.run({**self.settings, **changes}, self.cases, StandIn(script), self.path)
        return ending, out.getvalue()

    def lines(self):
        with open(self.path, encoding="utf-8") as f:
            return [json.loads(line) for line in f]

    def test_one_line_per_case_and_it_continues(self):
        ending, _ = self.go([reply(use("verdict", GOOD, "v"))])
        self.assertEqual((ending["why"], ending["new"], ending["left_to_do"]), ("all cases done", 6, 0))
        self.assertEqual(sorted(r["case"] for r in self.lines()), sorted(c["id"] for c in self.cases))
        self.assertIn("transcript", self.lines()[0])
        ending, _ = self.go([Exception("must not be called")])
        self.assertEqual(ending["new"], 0)
        self.assertEqual(len(self.lines()), 6)
        ending, _ = self.go([reply(use("verdict", GOOD, "v"))], repeats=2)       # only the second round is new
        self.assertEqual(ending["new"], 6)

    def test_429_spend_limit_ends_the_run_and_keeps_results(self):
        limit = Exception("429")
        limit.status_code, limit.body = 429, "enforced_spend_limit_reached"
        ok = reply(use("verdict", GOOD, "v"))
        ending, _ = self.go([ok, ok, limit])
        self.assertIn("stopped", ending["why"])
        self.assertEqual((ending["new"], ending["left_to_do"]), (2, 4))
        self.assertEqual(len(self.lines()), 2)

    def test_budget_stops_before_a_case_that_could_go_over(self):
        dear = reply(use("verdict", GOOD, "v"), tokens=(90_000, 0, 0, 1_000_000))      # $0.509 on this model
        ending, _ = self.go([dear], max_dollars=2.0)
        self.assertIn("budget", ending["why"])
        self.assertAlmostEqual(ending["spent"], 2 * 0.509)      # a third case could cost twice the dearest so far
        self.assertEqual((ending["new"], len(self.lines())), (2, 2))

    def test_another_error_skips_the_case_only(self):
        ok = reply(use("verdict", GOOD, "v"))
        ending, printed = self.go([ok, RuntimeError("connection lost"), ok])
        self.assertEqual((ending["why"], ending["new"], ending["left_to_do"]), ("all cases done", 5, 1))
        self.assertIn("connection lost", printed)

    def test_five_failures_in_a_row_stop_the_run(self):
        ending, _ = self.go([RuntimeError("bad setting")])
        self.assertIn("5 cases in a row failed", ending["why"])
        self.assertEqual((ending["new"], ending["left_to_do"]), (0, 6))

    def test_effort_for_all_models_or_one_each(self):
        client = StandIn([reply(use("verdict", GOOD, "v"))])
        settings = {**self.settings, "models": ["claude-haiku-5-5", "claude-sonnet-5-6"],
                    "effort": {"claude-sonnet-5-6": "high", "claude-haiku-5-5": None}}
        with contextlib.redirect_stdout(io.StringIO()):
            run.run(settings, self.cases[:1], client, self.path)
        sent = {r["model"]: r.get("output_config") for r in client.requests}
        self.assertEqual(sent, {"claude-haiku-5-5": None, "claude-sonnet-5-6": {"effort": "high"}})

    def test_repeats_for_all_models_or_one_number_each(self):
        ending, _ = self.go([reply(use("verdict", GOOD, "v"))], models=["claude-haiku-5-5", "claude-sonnet-5-6"],
                            repeats={"claude-haiku-5-5": 3, "claude-sonnet-5-6": 1})
        self.assertEqual(ending["new"], 6 * 4)
        self.assertEqual({(r["model"], r["repeat"]) for r in self.lines()},
                         {("claude-haiku-5-5", 0), ("claude-haiku-5-5", 1), ("claude-haiku-5-5", 2), ("claude-sonnet-5-6", 0)})

    def test_new_instructions_mean_a_new_run(self):
        self.go([reply(use("verdict", GOOD, "v"))])
        self.assertEqual({len(r["instructions"]) for r in self.lines()}, {12})
        real = analyst.read_instructions
        analyst.read_instructions = lambda: real() + "\nOne more rule."
        self.addCleanup(setattr, analyst, "read_instructions", real)
        ending, _ = self.go([reply(use("verdict", GOOD, "v"))])
        self.assertEqual(ending["new"], 6)

    def test_several_threads(self):
        ending, _ = self.go([reply(use("verdict", GOOD, "v"))], workers=4,
                            models=["claude-haiku-5-5", "claude-sonnet-5-6"])
        self.assertEqual(ending["new"], 12)
        self.assertEqual(len({(r["case"], r["model"]) for r in self.lines()}), 12)

    def test_the_key_is_never_printed_or_saved(self):
        os.environ["ANTHROPIC_API_KEY"] = "THIS-IS-THE-SECRET"
        self.addCleanup(os.environ.pop, "ANTHROPIC_API_KEY")
        _, printed = self.go([reply(use("about_server", {"server": "nope"}, "a")), RuntimeError("boom"),
                              reply(use("verdict", GOOD, "v"))])
        with open(self.path, encoding="utf-8") as f:
            self.assertNotIn("THIS-IS-THE-SECRET", printed + f.read())
        for name in ("analyst.py", "run.py", "tricks.py", "lookups.py", "score.py"):
            with open(os.path.join(run.HERE, name), encoding="utf-8") as f:
                source = f.read()
            self.assertNotIn("api_key", source.lower().replace("anthropic_api_key", ""), name)


if __name__ == "__main__":
    unittest.main()
