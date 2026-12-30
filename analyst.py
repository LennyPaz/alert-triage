"""analyst.py: one AI agent looks at one case and says "harmless" or "look closer".

The agent gets the alarm and six read-only look-ups (lookups.py). It may ask
at most 12 questions and then has to call the tool "verdict". This file knows
nothing about the truth of a case and never opens a file with it.
"""
import json
import os
import re
import threading
import time

import lookups

HERE = os.path.dirname(os.path.abspath(__file__))
MAX_LOOKUPS = 12
MAX_TOKENS = 16000

# Dollars per million tokens: input, 5-minute cache write, cache read, output.
PRICES_FROM = "2026-12-30"
PRICES = {"claude-opus-5-6":   (4.00, 5.00, 0.20, 20.00),
          "claude-sonnet-5-6": (2.00, 2.50, 0.10, 10.00),
          "claude-haiku-5-5":  (0.10, 0.125, 0.01, 0.50),
          "claude-fable-5-2":  (8.00, 10.00, 0.20, 40.00)}
# A prompt with more tokens than this costs this many times as much.
LONG_PROMPT = {"claude-haiku-5-5": (100_000, 5)}

VERDICT = lookups.tool("verdict", "Your answer. Call it once, when you are done.", {
    "verdict": {"type": "string", "enum": ["harmless", "look closer"]},
    "how_sure": {"type": "integer", "description": "How sure you are that your answer is the right one. "
                 "50 is a coin toss, 100 is certain."},
    "what_it_is": lookups.text("One sentence: what this traffic most likely is."),
    "reasons": {"type": "array", "description": "What you saw, each with the look-up it came from.",
                "items": {"type": "object", "additionalProperties": False,
                          "required": ["what_i_saw", "which_lookup"],
                          "properties": {"what_i_saw": {"type": "string"},
                                         "which_lookup": {"type": "string", "enum": ["alarm"] + lookups.NAMES}}}},
    "against": lookups.text("What speaks for the opposite answer."),
    "cannot_know": lookups.text("What these logs can't tell you."),
    "next_step": lookups.text("What a person should check next."),
    "also_worrying": {"type": "array", "description": "Other servers outside that the same computer talks to and that "
                      "worry you more than this alarm. Only servers you checked with a look-up. Usually empty.",
                      "items": {"type": "object", "additionalProperties": False, "required": ["server", "port", "why"],
                                "properties": {"server": lookups.text("Like server-0417."),
                                               "port": {"type": "integer"}, "why": lookups.text("What you saw.")}}},
})
TEXT_FIELDS = ("what_it_is", "against", "cannot_know", "next_step")


class StopRun(Exception):
    """The account has no money left, or the budget is used up. Stop, keep the results."""


class Budget:
    """Dollars that all threads share."""

    def __init__(self, dollars):
        self.limit, self.spent, self.held = dollars, 0.0, 0.0
        self.lock = threading.Lock()

    def start_case(self, estimate):
        """Hold money for a new case. False if that could go over the limit."""
        with self.lock:
            if self.spent + self.held + estimate > self.limit:
                return False
            self.held += estimate
            return True

    def end_case(self, estimate):
        with self.lock:
            self.held -= estimate

    def add(self, dollars):
        with self.lock:
            self.spent += dollars

    def used_up(self):
        with self.lock:
            return self.spent >= self.limit


def tokens_of(usage):
    """The four numbers of response.usage as a dict. A missing one counts as 0."""
    names = ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens", "output_tokens")
    get = usage.get if isinstance(usage, dict) else lambda name, default: getattr(usage, name, default)
    return {name: get(name, 0) or 0 for name in names}


def dollars(model, tokens):
    plain, write, read, out = PRICES[model]
    cost = (tokens["input_tokens"] * plain + tokens["cache_creation_input_tokens"] * write
            + tokens["cache_read_input_tokens"] * read + tokens["output_tokens"] * out) / 1e6
    limit, times = LONG_PROMPT.get(model, (None, 1))
    prompt = tokens["input_tokens"] + tokens["cache_creation_input_tokens"] + tokens["cache_read_input_tokens"]
    return cost * times if limit and prompt > limit else cost


def out_of_money(problem):
    """True for the two errors that mean: stop the whole run."""
    text = (str(getattr(problem, "body", "")) + " " + str(problem)).lower()
    limit_hit = getattr(problem, "status_code", None) == 429 and "enforced_spend_limit_reached" in text
    return limit_hit or "credit balance is too low" in text


def as_dict(block):
    """A block of a reply as plain data, for the transcript."""
    if isinstance(block, dict):
        return block
    if hasattr(block, "model_dump"):
        return block.model_dump(mode="json", exclude_none=True)
    return dict(vars(block))


def read_instructions():
    with open(os.path.join(HERE, "instructions.md"), encoding="utf-8") as f:
        return f.read()


def describe(case, book):
    """The first message: the alarm, as beacons.py printed it."""
    lines = [f"Alarm: computers call {case['server']} on port {case['port']} on a timer."]
    if case["port_note"]:
        lines.append(f"This port is often used for {case['port_note']}. Malware can use it too.")
    lines.append(f"Computers in this network that call this server at all: {case['computers_calling_server']}.")
    lines.append("Computers with an alarm for it:")
    for alarm in case["alarms"]:
        lines.append(f"- {alarm['computer']}: {alarm['score']} of 100 points. {alarm['what_beacons_py_says']}")
    lines.append(f"The recording runs from {lookups.say_time(book.first)} to {lookups.say_time(book.last)} (UTC).")
    return "\n".join(lines)


def checked(answer):
    """The verdict as the agent gave it, or an error text if it doesn't fit."""
    if answer.get("verdict") not in ("harmless", "look closer"):
        return None, 'verdict must be "harmless" or "look closer"'
    if not isinstance(answer.get("how_sure"), int) or not 50 <= answer["how_sure"] <= 100:
        return None, "how_sure must be a whole number from 50 (a coin toss) to 100. It is about your answer, whichever one it is."
    return tidy(answer), None


def tidy(answer):
    """The small model sometimes glues the next field onto the end of a text, tag and all:
    'no bytes were measured.</cannot_know> <parameter name="next_step">Find the process'.
    Cut that off, and put it where it belongs if that field came empty."""
    answer = dict(answer)
    for field in TEXT_FIELDS:
        text, tag, rest = (answer.get(field) or "").partition(f"</{field}>")
        answer[field] = text.strip()
        name = re.match(r'\s*<parameter name="(\w+)">', rest)
        if tag and name and name.group(1) in TEXT_FIELDS and len(answer.get(name.group(1)) or "") < 3:
            answer[name.group(1)] = rest[name.end():].strip()
    return answer


def look_at(client, case, book, model, effort=None, budget=None, instructions=None):
    """Run the agent on one case. Returns a dict with the verdict, the costs and the transcript."""
    instructions = instructions or read_instructions()
    messages = [{"role": "user", "content": describe(case, book)}]
    transcript = [dict(messages[0])]
    tools = lookups.TOOLS + [VERDICT]
    record = {"case": case["id"], "model": model, "effort": effort, "outcome": "no verdict", "verdict": None,
              "lookups": 0, "requests": 0, "dollars": 0.0, "tokens": tokens_of({}), "stops": []}
    started, asked_again = time.time(), False

    def finish():
        record.update(seconds=round(time.time() - started, 1), transcript=transcript)
        return record

    while record["requests"] < MAX_LOOKUPS + 6:           # a last guard against endless loops
        if budget and budget.used_up():
            raise StopRun("the budget is used up")
        settings = {"output_config": {"effort": effort}} if effort else {}
        try:
            response = client.messages.create(
                model=model, max_tokens=MAX_TOKENS, system=instructions, tools=tools, messages=messages,
                cache_control={"type": "ephemeral"}, **settings)
        except Exception as problem:
            if out_of_money(problem):
                raise StopRun("the account's limit is reached") from problem
            raise
        used = tokens_of(response.usage)
        cost = dollars(model, used)
        record["requests"] += 1
        record["dollars"] = round(record["dollars"] + cost, 6)
        record["tokens"] = {k: record["tokens"][k] + used[k] for k in used}
        record["stops"].append(response.stop_reason)
        if budget:
            budget.add(cost)
        content = list(response.content or [])
        if content:
            messages.append({"role": "assistant", "content": content})     # unchanged, as the API needs it
            transcript.append({"role": "assistant", "content": [as_dict(b) for b in content]})
        uses = [b for b in content if getattr(b, "type", None) == "tool_use"]
        cut_off = response.stop_reason != "tool_use"
        results = []
        for use in uses:                                   # all of them, also when they come in parallel
            result = {"type": "tool_result", "tool_use_id": use.id}
            if cut_off:
                result.update(content="The reply was cut off before this call was complete.", is_error=True)
            elif use.name == "verdict":
                answer, wrong = checked(dict(use.input))
                if answer and record["verdict"] is None:
                    record.update(outcome="verdict", **answer)
                result.update(content="Recorded." if answer else wrong, is_error=not answer)
            elif record["lookups"] >= MAX_LOOKUPS:
                result.update(content="No look-ups left. Call verdict now.", is_error=True)
            else:
                record["lookups"] += 1
                try:
                    result["content"] = json.dumps(book.run(use.name, dict(use.input)))
                except Exception as problem:               # the agent reads the error and can try again
                    result.update(content=f"{type(problem).__name__}: {problem}", is_error=True)
            results.append(result)
        if record["verdict"] is not None:
            transcript.append({"role": "user", "content": results})
            return finish()
        if uses and not cut_off:
            if record["lookups"] >= MAX_LOOKUPS:           # the list of tools has to stay the same, or the API refuses the conversation
                results[-1]["content"] += "\n\nThat was your last look-up. Only verdict is left. Call it now."
        else:                                              # the reply ended without a tool call, or was cut off
            if asked_again:
                return finish()
            asked_again = True
            results.append({"type": "text", "text": "You haven't called verdict yet. Call verdict now."})
        messages.append({"role": "user", "content": results})
        transcript.append({"role": "user", "content": results})
    return finish()
