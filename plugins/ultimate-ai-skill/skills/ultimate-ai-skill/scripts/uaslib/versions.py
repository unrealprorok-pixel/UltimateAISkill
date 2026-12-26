"""Names and versions of npm and PyPI packages (1.3.0): their order, and which version an installer takes for what a
package asks for ("^1.2", ">=1,<2"). Everything here is text of a registry or of a candidate: what is not plain gives
None, never an error, and no pattern repeats over a long text."""
import re
from functools import lru_cache

_MAX_WANTED = 300  # characters of a range

# ---- names (this module loads no other one, so that any module can ask it) -------------------------
NPM_NAME = re.compile(r"(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*", re.ASCII)
PY_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?", re.ASCII)


def valid_name(ecosystem, name) -> bool:
    if not isinstance(name, str):
        return False
    return (len(name) <= 214 and NPM_NAME.fullmatch(name) is not None if ecosystem == "npm"
            else len(name) <= 100 and PY_NAME.fullmatch(name) is not None)


# ---- npm (semver) --------------------------------------------------------------------------------
_SEMVER = re.compile(r"v?(\d{1,9})\.(\d{1,9})\.(\d{1,9})(?:-([0-9A-Za-z.-]{1,80}))?(?:\+[0-9A-Za-z.-]{1,80})?", re.ASCII)
_PART = r"(\*|[xX]|\d{1,9})"
_TERM = re.compile(r"(\^|~>?|>=|<=|>|<|=)?v?" + _PART + r"(?:\." + _PART + r"(?:\." + _PART
                   + r"(?:-([0-9A-Za-z.-]{1,80}))?(?:\+[0-9A-Za-z.-]{1,80})?)?)?", re.ASCII)
_SPACED = re.compile(r"(\^|~>?|[<>]=?|=) {1,20}(?=[\dvxX*])")
_RELEASED, _LOWEST = (1,), (0,)  # after every pre-release of the same number, before every one


def _marks(text) -> tuple:
    return (0,) + tuple((0, int(x), "") if x.isdigit() and len(x) < 20 else (1, 0, x) for x in text.split("."))


def _npm_key(version):
    m = _SEMVER.fullmatch(version)
    return (int(m[1]), int(m[2]), int(m[3]), _marks(m[4]) if m[4] else _RELEASED) if m else None


def _npm_term(term):
    """[(sign, key)] of one term of a range, with the number whose pre-releases it lets in; None when it is no term."""
    m = _TERM.fullmatch(term)
    if not m:
        return None
    sign, numbers = m[1] or "=", [None if x is None or x in "xX*" else int(x) for x in m.group(2, 3, 4)]
    if None in numbers:  # "1.x.3" means "1.x"
        at = numbers.index(None)
        numbers = numbers[:at] + [None] * (3 - at)
    major, minor, patch = numbers
    if major is None:
        return ([("<", (0, 0, 0, _LOWEST))] if sign in "<>" else []), None
    pre = _marks(m[5]) if m[5] and patch is not None else None
    low = (major, minor or 0, patch or 0, pre or (_RELEASED if patch is not None else _LOWEST))
    after = ((major + 1, 0, 0) if minor is None else (major, minor + 1, 0) if patch is None else None)
    let_in = low[:3] if pre else None
    if sign == "^":
        after = ((major + 1, 0, 0) if major or minor is None else (0, minor + 1, 0) if minor or patch is None else (0, 0, patch + 1))
        return [(">=", low), ("<", after + (_LOWEST,))], let_in
    if sign.startswith("~"):
        return [(">=", low), ("<", ((major + 1, 0, 0) if minor is None else (major, minor + 1, 0)) + (_LOWEST,))], let_in
    if after is None:
        return [(sign, low)], let_in
    after += (_LOWEST,)
    return {"=": [(">=", low), ("<", after)], ">": [(">=", after)], ">=": [(">=", low)], "<": [("<", low)], "<=": [("<", after)]}[sign], None


@lru_cache(maxsize=512)
def _npm_range(wanted):
    """[([(sign, key)], {numbers whose pre-releases fit})], one for each side of "||"; None when it is no range."""
    if len(wanted) > _MAX_WANTED:
        return None
    out = []
    for side in wanted.split("||"):
        terms = _SPACED.sub(r"\1", side.strip()).split()
        if len(terms) == 3 and terms[1] == "-":  # "1.0.0 - 2.3"
            terms = [">=" + terms[0], "<=" + terms[2]]
        signs, let_in = [], set()
        for term in terms:
            got = _npm_term(term)
            if got is None:
                return None
            signs += got[0]
            let_in |= {got[1]} - {None}
        out.append((signs, let_in))
    return out


def _holds(sign, key, limit) -> bool:
    return (key == limit if sign == "=" else key > limit if sign == ">" else key >= limit if sign == ">="
            else key < limit if sign == "<" else key <= limit)


def _npm_fits(key, sides) -> bool:
    return any(all(_holds(s, key, k) for s, k in signs) and (key[3] == _RELEASED or key[:3] in let_in) for signs, let_in in sides)


def npm_pick(wanted, versions, tags):
    """The version npm installs for the range ``wanted``: the one tagged "latest" when it fits, else the highest."""
    if not isinstance(wanted, str):
        return None
    wanted, tags = wanted.strip(), tags if isinstance(tags, dict) else {}
    have = {v: k for v in versions if isinstance(v, str) for k in [_npm_key(v)] if k}
    if wanted in tags:
        return tags[wanted] if tags[wanted] in have else None
    sides = _npm_range(wanted)
    if sides is None:
        return None
    latest = tags.get("latest")
    if latest in have and _npm_fits(have[latest], sides):
        return latest
    return max((v for v, k in have.items() if _npm_fits(k, sides)), key=have.get, default=None)


# ---- PyPI (PEP 440) ------------------------------------------------------------------------------
_PEP440 = re.compile(r"v?(?:(\d{1,9})!)?(\d{1,9}(?:\.\d{1,9}){0,9})(?:[-_.]?(alpha|beta|preview|pre|rc|a|b|c)[-_.]?(\d{0,9}))?"
                     r"(?:[-_.]?(post|rev|r)[-_.]?(\d{0,9})|-(\d{1,9}))?(?:[-_.]?(dev)[-_.]?(\d{0,9}))?(?:\+[a-z0-9._-]{1,60})?", re.ASCII | re.I)
_CLAUSE = re.compile(r"(===|==|!=|~=|<=|>=|<|>) {0,20}([0-9A-Za-z.!+_-]{1,60}?)(\.\*)?", re.ASCII)
_STAGE = {"a": 0, "alpha": 0, "b": 1, "beta": 1}


def _parts(version) -> "tuple | None":
    m = _PEP440.fullmatch(version)
    if not m:
        return None
    numbers = [int(x) for x in m[2].split(".")]
    pre = (_STAGE.get(m[3].lower(), 2), int(m[4] or 0)) if m[3] else None
    post = int(m[6] or m[7] or 0) if m[5] or m[7] else None
    return int(m[1] or 0), numbers, pre, post, int(m[9] or 0) if m[8] else None


def _pypi_key(version):
    p = _parts(version)
    if p is None:
        return None
    epoch, numbers, pre, post, dev = p
    while len(numbers) > 1 and not numbers[-1]:
        numbers.pop()
    before = (-1, 0) if pre is None and post is None and dev is not None else (3, 0) if pre is None else pre
    return epoch, tuple(numbers), before, -1 if post is None else post, (1, 0) if dev is None else (0, dev)


def _early(version) -> bool:
    p = _parts(version)
    return p is not None and (p[2] is not None or p[4] is not None)


def _same_start(version, start) -> bool:
    a, b = _parts(version), _parts(start)
    n = len(b[1])
    return a[0] == b[0] and (a[1] + [0] * n)[:n] == b[1]


def _clause_fits(version, sign, limit, star) -> bool:
    if sign == "===":
        return version == limit
    if star:
        return _same_start(version, limit) == (sign == "==")
    key, at = _pypi_key(version), _pypi_key(limit)
    if sign == "~=":
        return key >= at and _same_start(version, limit.rpartition(".")[0])
    if sign == "<" and _early(version) and not _early(limit) or sign == ">" and _parts(version)[3] is not None and _parts(limit)[3] is None:
        if _pypi_key(version)[:2] == at[:2]:  # "<2" is no 2.0rc1, ">2" is no 2.0.post1
            return False
    return key != at if sign == "!=" else _holds("=" if sign == "==" else sign, key, at)


def pypi_pick(wanted, versions):
    """The version pip and uv install for the specifiers ``wanted``: the highest that fits; an early one ("2.0rc1") only
    when the specifiers name one."""
    if not isinstance(wanted, str) or len(wanted) > _MAX_WANTED:
        return None
    clauses = []
    for part in wanted.split(","):
        if not part.strip():
            continue
        m = _CLAUSE.fullmatch(part.strip())
        if not m or m[1] != "===" and _parts(m[2]) is None or m[3] and m[1] not in ("==", "!=") or (
                m[1] == "~=" and (len(_parts(m[2])[1]) < 2 or _early(m[2]))):
            return None
        clauses.append((m[1], m[2], bool(m[3])))
    early = any(_early(limit) for _sign, limit, _star in clauses)
    fits = [v for v in versions if isinstance(v, str) and _parts(v) and (early or not _early(v))
            and all(_clause_fits(v, *c) for c in clauses)]
    return max(fits, key=_pypi_key, default=None)


# ---- both ----------------------------------------------------------------------------------------
def key(ecosystem, version):
    """What sorts the versions of one ecosystem ("npm", "pypi"); None for what is no version."""
    if not isinstance(version, str) or len(version) > 100:
        return None
    return (_npm_key if ecosystem == "npm" else _pypi_key)(version)
