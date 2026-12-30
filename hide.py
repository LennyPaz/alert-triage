"""hide.py: replace everything that could tell a model which recording it is.

The recordings are public, so a model may have read about them. Before
anything goes into the files that the look-ups read:

- every address inside the network becomes pc-07, every address outside
  becomes server-0417. The numbers come from a keyed hash, so they say nothing.
- all times move by a whole number of weeks into November and December 2026.
  Weekday and time of day stay the same.
- the attack domains that the labs made up are replaced by invented names of
  the same shape. Names of the lab's own computers are scrambled.
- long strings of hex digits in front of an attack domain are replaced, too. A
  DNS tunnel carries its data there, and in one recording the data said a lot.
- names of real public services stay, because a real analyst sees them too.

Only cases.py and the tests use this file. The agent never does.
"""
import hashlib
import hmac
import ipaddress
import json
import os
import re
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
KEY = b"calling-home analyst, hidden names, version 1"
WEEK = 7 * 24 * 3600
WINDOW = (datetime(2026, 11, 2, tzinfo=timezone.utc).timestamp(),
          datetime(2026, 12, 28, tzinfo=timezone.utc).timestamp())

# Endings that only exist inside a network. Names with them belong to the lab.
LOCAL_ENDINGS = {"local", "lab", "lan", "home", "corp", "internal", "localdomain", "workgroup"}
# Parts of local names that say nothing about the lab, so they can stay.
KEEP = {"wpad", "isatap", "desktop", "laptop", "localhost", "workgroup", "mshome", "dc", "gc",
        "pdc", "domains", "default", "first", "site", "name", "tcp", "udp", "arpa"} | LOCAL_ENDINGS

IP_LIKE = re.compile(r"(?<!\d)(\d{1,3})([.-])(\d{1,3})\2(\d{1,3})\2(\d{1,3})(?![.-]?\d)")
EPOCH = re.compile(r"(?<!\d)(1\d{9})(\d{3})?(?!\d)")          # a time as seconds or milliseconds since 1970
DAY = re.compile(r"(?<!\d)(20\d\d)([-/]?)([01]\d)\2([0-3]\d)(?!\d)")    # 2018-01-31, 2018/01/31 or 20180131
STAMP = re.compile(r"(?<!\d)(20\d\d)()([01]\d)([0-3]\d)(?=\d{4}(?:\d\d)?(?!\d))")     # 20180131 with a time glued on
MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]
DAY_WORDS = re.compile(r"(?<!\d)([0-3]?\d)([ /-])(" + "|".join(MONTHS) + r")\2(20\d\d)(?!\d)", re.I)   # 31 Jan 2018
NAME_LIKE = re.compile(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+")
PTR4 = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.in-addr\.arpa$", re.I)
HEX = re.compile(r"[0-9a-f]{10,}", re.I)
PTR6 = re.compile(r"^((?:[0-9a-f]\.){32})ip6\.arpa$", re.I)


def keyed(*parts):
    """A number that depends on the key and the parts, and on nothing else."""
    text = "\x00".join(str(p) for p in parts).encode()
    return hmac.new(KEY, text, hashlib.sha256).digest()


def kind_of(address):
    """'pc' for inside, 'server' for outside, 'broadcast' for addresses that mean 'everybody'."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    if ip.is_multicast or ip.is_unspecified or (ip.version == 4 and str(ip).endswith(".255")):
        return "broadcast"
    return "server" if ip.is_global else "pc"       # the same line beacons.py draws


def load_names():
    with open(os.path.join(HERE, "hidden_names.json"), encoding="utf-8") as f:
        return json.load(f)


class Hider:
    """Hides the addresses, names and times of one recording."""

    def __init__(self, recording, addresses, first, last, names=None, home=()):
        """home: computers of this network that have a public address. They count as inside."""
        self.recording = recording
        self.home = set(home)
        names = names or load_names()
        self.domains = {k.lower(): v for k, v in names["attack_domains"].items()}
        self.labels = {k.lower(): v for k, v in names["attack_labels"].items()}
        # Sort each kind by its keyed hash and number them in that order.
        self.token = {}
        for kind, width in (("pc", 2), ("server", 4), ("broadcast", 2)):
            mine = sorted((a for a in set(addresses) if ("pc" if a in self.home else kind_of(a)) == kind),
                          key=lambda a: keyed(recording, a))
            width = max(width, len(str(len(mine))))
            for number, a in enumerate(mine, 1):
                self.token[a] = f"{kind}-{number:0{width}d}"
        # Whole weeks, so that the recording starts in the window. The keyed hash picks which week.
        weeks = [k for k in range(0, 3200)
                 if WINDOW[0] <= first + k * WEEK and last + k * WEEK <= WINDOW[1]]
        self.shift = WEEK * weeks[keyed(recording, "week")[0] % len(weeks)]
        self.days = (first - 3 * 86400, last + 3 * 86400)      # times written inside texts, around the recording

    # ---- single values

    def time(self, seconds):
        return seconds + self.shift

    def address(self, address):
        if address in self.token:
            return self.token[address]
        try:                                   # the same address written another way
            return self.token.get(str(ipaddress.ip_address(address)), "unknown")
        except ValueError:
            return "unknown"

    def _scramble(self, part):
        """Same length, same look: letters become other letters, digits other digits."""
        if part.lower() in KEEP or not part:
            return part
        stream = keyed(self.recording, "name", part.lower())
        out = []
        for i, ch in enumerate(part):
            n = stream[i % len(stream)] + i
            if ch.isdigit():
                out.append("0123456789"[n % 10])
            elif ch.isalpha() and ch.isascii():
                new = "abcdefghijklmnopqrstuvwxyz"[n % 26]
                out.append(new.upper() if ch.isupper() else new)
            else:
                out.append(ch)
        return "".join(out)

    def _local(self, name):
        return ".".join(label if label.startswith("_") else
                        "-".join(self._scramble(p) for p in label.split("-"))
                        for label in name.split("."))

    def _payload(self, label):
        """Hex digits in the name of a tunnel are data. Other digits, same length, same kind."""
        if not HEX.fullmatch(label):
            return label
        digits, n = "", 0
        while len(digits) < len(label):
            digits += keyed(self.recording, "payload", label.lower(), n).hex()
            n += 1
        return digits[:len(label)]

    def _attack(self, name):
        """Replace a lab's attack domain inside a name, or return None."""
        low = name.lower()
        for real, invented in self.domains.items():
            if low == real or low.endswith("." + real):
                front = name[:len(name) - len(real)]
                front = ".".join(self._payload(self.labels.get(label.lower(), label)) for label in front.split("."))
                return front + invented
        return None

    def name(self, name):
        """A DNS name, a web host or the server name of a certificate."""
        if not name or name in ("-", "(empty)"):
            return name
        bare, colon, port = name.rstrip(".").partition(":")
        if colon and port.isdigit():           # a web host with a port
            return self.name(bare) + ":" + port
        bare = name.rstrip(".")
        if kind_of(bare):
            return self.address(bare)
        ptr = PTR4.match(bare)
        if ptr:
            return self.address(".".join(reversed(ptr.groups()))) + ".in-addr.arpa"
        ptr = PTR6.match(bare)
        if ptr:
            digits = "".join(reversed(ptr.group(1).split(".")[:-1]))
            groups = ":".join(digits[i:i + 4] for i in range(0, 32, 4))
            return self.address(groups) + ".ip6.arpa"
        attack = self._attack(bare)
        if attack is not None:
            return attack
        labels = bare.lower().split(".")
        last = labels[-1]
        if len(labels) == 1 and last.isalpha() and len(last) <= 4:
            return bare                        # a question for an ending like "org" itself
        if any(c.isalnum() for c in bare) and (
                len(labels) == 1 or last in LOCAL_ENDINGS or len(set(labels)) == 1
                or not (last.isalpha() or last.startswith("xn--"))):
            return self._local(bare)
        return self.text(bare)

    def text(self, text):
        """Free text: a path, a user agent, the subject of a certificate, a DNS answer."""
        if not text or text in ("-", "(empty)"):
            return text

        def address(match):
            a, sep, b, c, d = match.groups()
            real = ".".join(str(int(x)) for x in (a, b, c, d) if int(x) < 256)
            return self.token.get(real, match.group(0))    # only addresses of this recording

        def name(match):
            found = match.group(0)
            attack = self._attack(found)
            if attack is not None:
                return attack
            if found.lower().rsplit(".", 1)[-1] in LOCAL_ENDINGS:
                return self._local(found)
            return found

        def epoch(match):
            seconds = int(match.group(1))
            if not self.days[0] <= seconds <= self.days[1]:
                return match.group(0)
            return str(seconds + self.shift) + (match.group(2) or "")

        def moved(year, month, number, form, unchanged):
            try:
                noon = datetime(int(year), int(month), int(number), 12, tzinfo=timezone.utc).timestamp()
            except ValueError:
                return unchanged
            if not self.days[0] <= noon <= self.days[1]:
                return unchanged
            return datetime.fromtimestamp(noon + self.shift, timezone.utc).strftime(form)

        def day(match):
            year, sep, month, number = match.groups()
            return moved(year, month, number, f"%Y{sep}%m{sep}%d", match.group(0))

        def day_words(match):
            number, sep, month, year = match.groups()
            return moved(year, MONTHS.index(month.lower()) + 1, number, f"%d{sep}%b{sep}%Y", match.group(0))

        text = DAY_WORDS.sub(day_words, STAMP.sub(day, DAY.sub(day, EPOCH.sub(epoch, text))))
        return NAME_LIKE.sub(name, IP_LIKE.sub(address, text))

    def key(self):
        """Everything needed to undo it. Goes into build/truth/, which the agent never reads."""
        return {"recording": self.recording, "shift_seconds": self.shift, "addresses": self.token}
