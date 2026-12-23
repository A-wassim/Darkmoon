"""Version comparison that tolerates the many styles found in CPE data."""
import re
from functools import total_ordering

PRE = {"dev": -5, "alpha": -4, "a": -4, "beta": -3, "b": -3, "pre": -2, "preview": -2, "rc": -1, "cr": -1}
_TOKEN = re.compile(r"\d+|[a-z]+")
_PRE_UPDATE = re.compile(r"^(dev|alpha|beta|pre|preview|rc|cr)[\d._-]*$")


@total_ordering
class Version:
    """1.0rc1 < 1.0 < 1.0a-style patch letters (OpenSSL 1.0.1f > 1.0.1); 1.0 == 1.0.0."""

    def __init__(self, text: str):
        text = re.sub(r"^v(?=\d)", "", text.strip().lower())
        tokens = _TOKEN.findall(text)
        self.parts: list[tuple[int, int, str]] = []
        for i, tok in enumerate(tokens):
            if tok.isdigit():
                self.parts.append((1, int(tok), ""))
            elif tok in PRE and (len(tok) > 1 or (i + 1 < len(tokens) and tokens[i + 1].isdigit())):
                self.parts.append((-1, PRE[tok], ""))
            else:
                self.parts.append((0, 1, tok))
        while self.parts and self.parts[-1] == (1, 0, ""):
            self.parts.pop()

    def _cmp(self, other: "Version") -> int:
        pad = (0, 0, "")
        for i in range(max(len(self.parts), len(other.parts))):
            a = self.parts[i] if i < len(self.parts) else pad
            b = other.parts[i] if i < len(other.parts) else pad
            # An explicit zero equals a missing part: 1.0-rc1 vs 1.0.0-rc1 is rare enough to ignore.
            a = pad if a == (1, 0, "") else a
            b = pad if b == (1, 0, "") else b
            if a != b:
                return -1 if a < b else 1
        return 0

    def __eq__(self, other):
        return self._cmp(other) == 0

    def __lt__(self, other):
        return self._cmp(other) < 0

    __hash__ = None


def parse_user_version(text: str) -> tuple[str, str] | None:
    """'1.2' -> ('1.2', '1.2'); '1.0 - 2.0' -> ('1.0', '2.0'); blank -> None (any version)."""
    text = text.strip()
    if not text or text in {"*", "-"}:
        return None
    m = re.fullmatch(r"(\S+)\s+(?:-|–|to)\s+(\S+)", text)
    return (m[1], m[2]) if m else (text, text)


def affects(user: tuple[str, str] | None, r) -> bool:
    """Does CPE range r (CpeRange-like) overlap the user's version or version range?"""
    if user is None:
        return True
    lo, hi = Version(user[0]), Version(user[1])
    if r.version not in ("*", "-", ""):
        if _PRE_UPDATE.match(r.update or ""):
            v = Version(r.version + r.update)
        else:
            v = Version(r.version)
        return lo <= v <= hi
    if r.start_incl and hi < Version(r.start_incl):
        return False
    if r.start_excl and hi <= Version(r.start_excl):
        return False
    if r.end_incl and lo > Version(r.end_incl):
        return False
    if r.end_excl and lo >= Version(r.end_excl):
        return False
    return True
