"""lookups.py: the questions an analyst can ask about one recording.

Every answer comes from a SQLite file in build/ that cases.py wrote. The file
is opened read-only. An answer is a small dict that fits into about 1,200
tokens. If rows had to go, "left_out" says how many. Nothing here guesses:
if a log is missing, the answer says so.
"""
import json
import os
import sqlite3
from datetime import datetime, timezone
from statistics import median

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD = os.path.join(HERE, "build")
MAX_CHARS = 4800        # about 1,450 tokens at 3.3 characters per token
CLOSE = 0.15            # a pause "fits" if it is within 15% of the usual one, as in beacons.py

# How Zeek says a connection ended, in plain words.
ENDINGS = {"SF": "answered and closed normally", "S0": "no answer", "REJ": "refused",
           "S1": "answered, still open when the recording ended", "RSTO": "answered, then the computer cut it off",
           "RSTR": "answered, then the server cut it off", "RSTOS0": "no answer, the computer gave up",
           "RSTRH": "half seen, the server cut it off", "S2": "answered, only the computer closed",
           "S3": "answered, only the server closed", "SH": "half seen, the server never showed",
           "SHR": "half seen, only the server's side", "OTH": "only the middle was seen"}


def ended(row):
    """How one call ended. UDP has no hang-up, so there it only says if an answer came."""
    received, state, proto = row[3], row[4], row[6]
    if proto == "udp":
        return "answered" if (received or 0) > 0 or state == "SF" else "no answer"
    return ENDINGS.get(state, state or "unknown")


def say_time(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def read_time(text):
    return datetime.strptime(text.strip()[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()


def clip(text, limit=100):
    if text is None or len(text) <= limit:
        return text
    return f"{text[:limit]}... (+{len(text) - limit} characters)"


def fit(answer):
    """Drop rows from the longest list until the answer is small enough. Count what went."""
    left_out = answer.setdefault("left_out", {})
    while len(json.dumps(answer)) > MAX_CHARS:
        lists = {k: v for k, v in answer.items() if isinstance(v, list) and len(v) > 1}
        if not lists:
            break
        longest = max(lists, key=lambda k: len(json.dumps(lists[k])))
        answer[longest].pop()
        left_out[longest] = left_out.get(longest, 0) + 1
    return answer


class Lookups:
    def __init__(self, recording_file, layer=None):
        path = os.path.join(BUILD, recording_file + ".sqlite")
        self.db = sqlite3.connect(f"file:{path}?mode=ro", uri=True, check_same_thread=False)
        if layer:
            self.db.executescript(layer)        # only tricks.py uses this: temporary views, nothing on disk
        self.has = {k[4:]: v == "1" for k, v in self.q("select key, value from info where key like 'has_%'")}
        self.first, self.last = (float(self.q("select value from info where key=?", k)[0][0]) for k in ("first", "last"))

    def close(self):
        self.db.close()

    def q(self, sql, *values):
        return self.db.execute(sql, values).fetchall()

    def top(self, sql, *values, limit=5):
        """Run a 'select thing, count' query. Returns the first rows and how many rows are left out."""
        rows = self.q(sql, *values)
        return [list(r) for r in rows[:limit]], max(0, len(rows) - limit)

    def known(self, token):
        row = self.q("select kind, owner, known, name from address where token=?", token)
        if not row:
            raise ValueError(f"no {token!r} in this recording. Use the names from the alarm or from another look-up.")
        return row[0]

    def describe(self, token):
        """A short note on an address, to put next to it in a list."""
        kind, owner, known, name = self.known(token)
        if kind != "server":
            return "inside the network" if kind == "pc" else "broadcast address"
        return "; ".join(x for x in (known, name, owner and f"network of {owner}") if x) or "nothing known"

    def alarms(self, column, token, limit):
        """The alarms of the day for a computer or for a server, as short rows, and how many are left out."""
        rows = self.q(f"select computer, server, port, usual_pause from alarm where {column}=? order by server, port, computer", token)
        other = "server" if column == "computer" else "computer"
        return [{other: r[1 if other == "server" else 0], "port": r[2], "usual_pause": r[3]} for r in rows[:limit]], max(0, len(rows) - limit)

    def leads_to(self, name):
        """The servers whose address was the answer to a DNS question for this name, and what is known about calls to them."""
        rows = self.q("select server, count(*) from answer where query=? group by 1 order by 2 desc, 1 limit 3", name)
        out = []
        for server, _ in rows:
            calls, callers = self.q("select count(*), count(distinct orig) from conn where resp=?", server)[0]
            has = self.q("select distinct port from alarm where server=? order by 1", server)
            out.append({"server": server, "calls_to_it": calls, "computers_that_call_it": callers,
                        "alarm_of_its_own": "yes, port " + ", ".join(str(p) for (p,) in has) if has else "no"})
        return out or "no address in the answers"

    # ------------------------------------------------------------ the six questions

    def about_computer(self, pc):
        self.known(pc)
        out, into = self.q("select count(*), min(ts), max(ts) from conn where orig=?", pc)[0], \
            self.q("select count(*), min(ts), max(ts) from conn where resp=?", pc)[0]
        if not out[0] + into[0]:
            return fit({"computer": pc, "note": "no connections from or to it"})
        times = [t for t in (out[1], out[2], into[1], into[2]) if t is not None]
        start = int(self.first // 3600)
        hours = [0] * (int(self.last // 3600) - start + 1)
        for hour, n in self.q("select cast(ts/3600 as int), count(*) from conn where orig=? group by 1", pc):
            hours[hour - start] = n
        busiest, more = self.top("""select resp, port, proto, count(*) from conn where orig=?
                                    group by 1,2,3 order by 4 desc, 1""", pc, limit=10)
        mine, more_alarms = self.alarms("computer", pc, 8)
        offers, more_offers = self.top("""select port, proto, count(distinct orig), count(*),
                                          sum(state in ('SF','S1','S2','S3','RSTO','RSTR')) from conn
                                          where resp=? group by 1,2 order by 4 desc""", pc, limit=6)
        return fit({
            "computer": pc, "first_sign": say_time(min(times)), "last_sign": say_time(max(times)),
            "calls_it_made": out[0], "calls_it_got": into[0],
            "hours_with_calls": f"{sum(1 for n in hours if n)} of the {len(hours)} hours in the recording",
            "calls_per_hour_starting": say_time(start * 3600), "calls_per_hour": hours,
            "different_servers_outside": self.q("""select count(distinct resp) from conn
                                                   where orig=? and resp like 'server-%'""", pc)[0][0],
            "different_computers_inside": self.q("""select count(distinct resp) from conn
                                                    where orig=? and resp like 'pc-%'""", pc)[0][0],
            "busiest_destinations": [{"to": r, "port": p, "proto": pr, "calls": n, "what": self.describe(r)}
                                     for r, p, pr, n in busiest],
            "services_it_offers": [{"port": p, "proto": pr, "callers": c, "calls": n, "answered": a}
                                   for p, pr, c, n, a in offers],
            "alarms_of_this_computer": mine,
            "left_out": {"busiest_destinations": more, "services_it_offers": more_offers,
                         "alarms_of_this_computer": more_alarms}})

    def about_server(self, server):
        kind, owner, known, _name = self.known(server)
        total = self.q("select count(*), min(ts), max(ts), sum(sent), sum(received) from conn where resp=?", server)[0]
        answer = {"server": server,
                  "network_owner_today": owner or ("not in the owner table" if kind == "server" else "inside the network"),
                  "owner_note": "The owner is from a table of 2026. The recording may be older.",
                  "known_as": known, "left_out": {}}
        if not total[0]:
            answer["note"] = "no connections to it"
        else:
            answer.update(calls_it_got=total[0], first_sign=say_time(total[1]), last_sign=say_time(total[2]),
                          bytes_to_it=total[3] or 0, bytes_from_it=total[4] or 0)
        callers, more = self.top("""select orig, port, proto, count(*), sum(sent), sum(received), min(ts), max(ts)
                                    from conn where resp=? group by 1,2,3 order by 4 desc, 1""", server, limit=16)
        answer["who_calls_it"] = [{"computer": o, "port": p, "proto": pr, "calls": n, "bytes_sent": s or 0,
                                   "bytes_received": r or 0, "first": say_time(a), "last": say_time(b)}
                                  for o, p, pr, n, s, r, a, b in callers]
        answer["left_out"]["who_calls_it"] = more
        answer["alarms_for_it"], answer["left_out"]["alarms_for_it"] = self.alarms("server", server, 6)
        if self.has["dns"]:
            names, more = self.top("""select query, count(*), count(distinct asker) from answer where server=?
                                      group by 1 order by 2 desc, 1""", server, limit=6)
            answer["names_that_led_here"] = [{"name": clip(q, 80), "times": n, "askers": a} for q, n, a in names] \
                or "no computer got this address as an answer to a DNS question"
            answer["left_out"]["names_that_led_here"] = more
        else:
            answer["names_that_led_here"] = "no DNS log in this recording"
        if self.has["ssl"]:
            for column, key in (("server_name", "names_asked_for_in_tls"), ("subject", "certificate_subjects"),
                                ("issuer", "certificate_issuers"), ("validation", "certificate_checks")):
                rows, more = self.top(f"""select {column}, count(*) from ssl where resp=? and {column} is not null
                                          group by 1 order by 2 desc, 1""", server, limit=3)
                answer[key] = [[clip(v, 90), n] for v, n in rows]
                answer["left_out"][key] = more
            if not self.q("select 1 from ssl where resp=? limit 1", server):
                answer["tls_note"] = "no TLS session with this server in the log"
        else:
            answer["tls_note"] = "no TLS log in this recording"
        if self.has["http"]:
            hosts, more = self.top("""select host, count(*) from http where resp=? group by 1
                                      order by 2 desc, 1""", server, limit=4)
            answer["web_hosts"] = [[clip(h, 80), n] for h, n in hosts] or "no web request to this server in the log"
            answer["left_out"]["web_hosts"] = more
        else:
            answer["web_hosts"] = "no web log in this recording"
        return fit(answer)

    def calls(self, pc, server, port, start="", how_many=10):
        self.known(pc), self.known(server)
        rows = self.q("""select ts, duration, sent, received, state, service, proto from conn
                         where orig=? and resp=? and port=? order by ts""", pc, server, int(port))
        if not rows:
            return fit({"computer": pc, "server": server, "port": port, "calls": 0,
                        "note": "no calls from this computer to this server on this port"})
        times = [r[0] for r in rows]
        gaps = [b - a for a, b in zip(times, times[1:])]
        endings = {}
        for r in rows:
            endings[ended(r)] = endings.get(ended(r), 0) + 1
        answer = {"computer": pc, "server": server, "port": port, "calls": len(rows),
                  "first": say_time(times[0]), "last": say_time(times[-1]),
                  "services_zeek_saw": sorted({r[5] or "not recognised" for r in rows}) if self.has.get("service", True)
                  else "this kind of recording has no such field",
                  "how_they_ended": endings}
        if gaps:
            usual = median(gaps)
            ordered = sorted(gaps)
            answer["pause_seconds"] = {
                "usual": round(usual, 2), "shortest": round(ordered[0], 2), "longest": round(ordered[-1], 2),
                "one_in_ten_is_under": round(ordered[len(ordered) // 10], 2),
                "one_in_ten_is_over": round(ordered[len(ordered) * 9 // 10], 2),
                "share_within_15_percent_of_usual": round(sum(abs(g - usual) <= CLOSE * usual for g in gaps) / len(gaps), 2)}
        for column, key in ((2, "bytes_sent"), (3, "bytes_received"), (1, "seconds_open")):
            values = [r[column] for r in rows if r[column] is not None]
            answer[key] = {"usual": round(median(values), 2), "smallest": round(min(values), 2),
                           "largest": round(max(values), 2), "different_values": len(set(values)),
                           "not_measured": len(rows) - len(values)} if values else "not measured"
        begin = read_time(start) if start and start.strip() else times[0]
        how_many = max(1, min(int(how_many), 20))
        shown = [r for r in rows if r[0] >= begin][:how_many]
        answer["line_columns"] = ["time", "seconds_open", "bytes_sent", "bytes_received", "ended"]
        answer["lines"] = [[say_time(r[0]), r[1] if r[1] is None else round(r[1], 2), r[2], r[3],
                            ended(r)] for r in shown]
        answer["left_out"] = {"lines": len(rows) - len(shown)}
        return fit(answer)

    def names_asked(self, who):
        kind = self.known(who)[0]
        if not self.has["dns"]:
            return fit({"who": who, "note": "no DNS log in this recording"})
        side = "resp" if kind == "server" else "orig"
        rows = self.q(f"select query, qtype, rcode, {'orig' if side == 'resp' else 'resp'} from dns where {side}=?", who)
        if not rows:
            return fit({"who": who, "questions": 0, "note": "no DNS questions " +
                        ("to this server" if side == "resp" else "from this computer") + " in the log"})
        names, types, codes, others, groups = {}, {}, {}, {}, {}
        for query, qtype, rcode, other in rows:
            query = query or "(none)"
            names[query] = names.get(query, 0) + 1
            qtype = qtype or "type not in the log"
            types[qtype] = types.get(qtype, 0) + 1
            codes[rcode or "no answer seen"] = codes.get(rcode or "no answer seen", 0) + 1
            others[other] = others.get(other, 0) + 1
            parent = ".".join(query.split(".")[-2:])
            g = groups.setdefault(parent, [0, set()])
            g[0] += 1
            g[1].add(query)
        by_count = sorted(names, key=lambda n: (-names[n], n))
        parents = sorted(groups, key=lambda p: (-groups[p][0], p))
        partners = sorted(others, key=lambda o: (-others[o], o))
        return fit({
            "who": who, "meaning": "questions sent to this server" if side == "resp" else "questions this computer asked",
            "questions": len(rows), "different_names": len(names),
            "usual_name_length": median(len(n) for n in names),
            "longest_name_length": max(len(n) for n in names),
            "types": types, "answers": codes,
            "asked_by" if side == "resp" else "asked_to": [[o, others[o]] for o in partners[:6]],
            "by_parent_name": [{"parent": p, "questions": groups[p][0], "different_names": len(groups[p][1])}
                               for p in parents[:8]],
            "most_asked": [{"name": clip(n, 80), "times": names[n], "leads_to": self.leads_to(n)} for n in by_count[:6]],
            "asked_once_examples": [clip(n, 80) for n in by_count if names[n] == 1][:4],
            "left_out": {"asked_by" if side == "resp" else "asked_to": max(0, len(partners) - 6),
                         "by_parent_name": max(0, len(parents) - 8), "most_asked": max(0, len(names) - 6),
                         "asked_once_examples": max(0, sum(1 for n in names.values() if n == 1) - 4)}})

    def web_requests(self, pc, server):
        self.known(pc), self.known(server)
        if not self.has["http"]:
            return fit({"computer": pc, "server": server, "note": "no web log in this recording"})
        where = "from http where orig=? and resp=?"
        count, first, last = self.q(f"select count(*), min(ts), max(ts) {where}", pc, server)[0]
        if not count:
            return fit({"computer": pc, "server": server, "requests": 0,
                        "note": "no web request from this computer to this server in the log. "
                                "Encrypted traffic (TLS) never shows up here."})
        answer = {"computer": pc, "server": server, "requests": count,
                  "first": say_time(first), "last": say_time(last), "left_out": {}}
        for column, key, limit, width in (("method", "methods", 4, 20), ("host", "hosts", 4, 80),
                                          ("uri", "paths", 6, 120), ("user_agent", "user_agents", 3, 160),
                                          ("status", "answers", 5, 20), ("mime", "kinds_of_content", 4, 60)):
            rows, more = self.top(f"select {column}, count(*) {where} group by 1 order by 2 desc, 1", pc, server, limit=limit)
            answer[key] = [[clip(v, width), n] for v, n in rows]
            answer["left_out"][key] = more
        sizes = self.q(f"select sent, received {where}", pc, server)
        answer["usual_bytes_sent"] = median(s or 0 for s, _ in sizes)
        answer["usual_bytes_received"] = median(r or 0 for _, r in sizes)
        return fit(answer)

    def around(self, pc, time, minutes=5):
        self.known(pc)
        minutes = max(1, min(int(minutes), 60))
        middle = read_time(time)
        a, b = middle - 60 * minutes, middle + 60 * minutes
        rows = self.q("""select resp, port, proto, count(*), min(ts) from conn where orig=? and ts between ? and ?
                         group by 1,2,3 order by 5""", pc, a, b)
        incoming = self.q("select count(*) from conn where resp=? and ts between ? and ?", pc, a, b)[0][0]
        answer = {"computer": pc, "from": say_time(a), "to": say_time(b),
                  "calls_it_made": sum(r[3] for r in rows), "calls_it_got": incoming,
                  "destinations": [{"first": say_time(t), "to": r, "port": p, "proto": pr, "calls": n,
                                    "what": self.describe(r)} for r, p, pr, n, t in rows[:14]],
                  "left_out": {"destinations": max(0, len(rows) - 14)}}
        if self.has["dns"]:
            names, more = self.top("""select query, count(*), min(ts) from dns where orig=? and ts between ? and ?
                                      group by 1 order by 3""", pc, a, b, limit=10)
            answer["names_it_asked"] = [[say_time(t), clip(q, 70), n] for q, n, t in names]
            answer["left_out"]["names_it_asked"] = more
        else:
            answer["names_it_asked"] = "no DNS log in this recording"
        if self.has["http"]:
            hosts, more = self.top("""select host, count(*), min(ts) from http where orig=? and ts between ? and ?
                                      group by 1 order by 3""", pc, a, b, limit=6)
            answer["web_hosts"] = [[say_time(t), clip(h, 70), n] for h, n, t in hosts]
            answer["left_out"]["web_hosts"] = more
        return fit(answer)

    def run(self, name, arguments):
        """Call a look-up by its name, the way the agent does."""
        if name not in NAMES:
            raise ValueError(f"no look-up called {name!r}")
        return getattr(self, name)(**arguments)


def text(description):
    return {"type": "string", "description": description}


def tool(name, description, properties):
    """The description of one look-up in the form the model API wants."""
    return {"name": name, "description": description, "strict": True,
            "input_schema": {"type": "object", "properties": properties,
                             "required": list(properties), "additionalProperties": False}}


PC = text("A computer inside the network, like pc-07.")
SERVER = text("A server outside the network, like server-0417.")
TOOLS = [
    tool("about_computer", "What a computer inside the network does: when it is active, how many servers it calls, "
         "its busiest destinations, which services it offers to others, and all its alarms of the day.", {"pc": PC}),
    tool("about_server", "What is known about a server: the DNS names that led computers to it, names in "
         "certificates and web requests, who owns its network today, which computers call it on which ports, and "
         "which of them have an alarm for it.",
         {"server": SERVER}),
    tool("calls", "The calls from one computer to one server and port: how many, the usual pause, how even the "
         "pauses are, sizes, how the calls ended, and a few raw lines.",
         {"pc": PC, "server": SERVER, "port": {"type": "integer", "description": "The server's port."},
          "start": text("Show raw lines from this time on, as 2026-11-30 14:05:00. Empty for the first calls."),
          "how_many": {"type": "integer", "description": "How many raw lines, at most 20."}}),
    tool("names_asked", "DNS questions. For a server: the questions sent to it. For a computer: the questions it "
         "asked. How many, how many different names, how long they are, the types, and the names asked most. For "
         "those: which server the name leads to, how many computers call it, and if it has an alarm of its own.",
         {"who": text("A server like server-0417 or a computer like pc-07.")}),
    tool("web_requests", "Unencrypted web requests from one computer to one server: methods, hosts, paths, "
         "user agents and answers.", {"pc": PC, "server": SERVER}),
    tool("around", "What else a computer did around a time, for example right before its first call to the server.",
         {"pc": PC, "time": text("The middle of the window, as 2026-11-30 14:05:00."),
          "minutes": {"type": "integer", "description": "Minutes before and after, at most 60."}}),
]
NAMES = [t["name"] for t in TOOLS]
