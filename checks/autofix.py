#!/usr/bin/env python3
"""Verified configuration fixes for a failed pqassay run.

When checks fail, this module looks for key exchange configuration lines it
knows how to rewrite (nginx ssl_ecdh_curve, Apache SSLOpenSSLConfCmd, HAProxy
curves, Caddy curves, Envoy ecdh_curves, Traefik/Go CurvePreferences, Node
ecdhCurve, Python set_ecdh_curve, Java jdk.tls.namedGroups, Erlang/Elixir
supported_groups, PostgreSQL ssl_groups, OpenSSL group lists in C and
openssl.cnf, OpenSSH KexAlgorithms), and proposes a change.

A change is only offered as a fix after it was verified: pqassay applies it to
a copy of the code under test, rebuilds the application and runs every check
again. The fix is "verified" only if the run then passes and no check that
passed before got worse. Otherwise the report says that no verified fix was
found. Nothing is ever committed; the result is a patch in the report and,
where the workflow may comment, GitHub suggested changes (suggest.py).

Rewrites are deliberately conservative: a value is only rewritten when every
name in it is a known group or algorithm name and it uses no advanced syntax
(OpenSSL "?", "*", "-" or DEFAULT, OpenSSH "+", "-", "^"). Anything else is
left alone, so the fix never drops a setting pqassay does not understand.
"""

from __future__ import annotations

import difflib
import re
import shutil
import tempfile
import time
from dataclasses import asdict, dataclass, replace
from pathlib import Path, PurePosixPath
from typing import Callable

import cargo_bump
import dep_bump
import image_bump
import pqassay

# Most changes proposed in one run; more than this means pqassay is probably
# matching something it should not.
MAX_CHANGES = 8
# Never start a verification run unless at least this much of the overall
# time limit is left beyond the estimated run time.
SAFETY_MARGIN_S = 30


@dataclass
class Change:
    """Replace lines start_line..end_line (1-based, inclusive) of path."""

    path: str            # relative to the source root, "/" separated
    start_line: int
    end_line: int
    old: list[str]
    new: list[str]
    template: str        # id of the template that produced it
    explanation: str
    # Second choice, tried only if the change does not verify: the same
    # OpenSSL group list without group tuples, for stacks that parse the
    # list syntax but not tuples (BoringSSL).
    alternative: list[str] | None = None
    # Base image upgrades (image_bump.py): registry names to look the new
    # image up under, when the line pins a digest that must be replaced.
    lookup: list[str] | None = None
    # Library upgrades (dep_bump.py): the pin to look up on PyPI; new holds
    # a placeholder until then.
    pending: dict | None = None


# --------------------------------------------------------------------------
# Group name tables
# --------------------------------------------------------------------------

# OpenSSL TLS group names, lower-cased; aliases of P-256 etc. included.
OPENSSL_PQ = {"x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024",
              "x448mlkem1024", "mlkem512", "mlkem768", "mlkem1024"}
OPENSSL_CLASSICAL = {
    "x25519", "x448", "secp256r1", "prime256v1", "p-256", "secp384r1", "p-384",
    "secp521r1", "p-521", "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144",
    "ffdhe8192", "brainpoolp256r1tls13", "brainpoolp384r1tls13",
    "brainpoolp512r1tls13", "brainpoolp256r1", "brainpoolp384r1", "brainpoolp512r1",
}
P256_NAMES = {"secp256r1", "prime256v1", "p-256"}


HYBRID = "X25519MLKEM768"


def fix_openssl_groups(value: str, spaced: bool = True, prefer: str = HYBRID,
                       flat: bool = False) -> str | None:
    """A fixed OpenSSL group list ("X25519MLKEM768 / X25519:P-256" style),
    or None if the value is already fine or uses syntax pqassay leaves alone.

    The hybrid group goes first, in its own tuple, so servers prefer it and
    clients send its key share; the classical groups the list had stay in
    the second tuple, with X25519 and P-256 added if missing (most legacy
    clients offer one of the two). With a policy group (pqassay.yml
    require-group), that group goes first and X25519MLKEM768 follows it in
    the same tuple, so policy peers get the required group and everyone else
    still gets a hybrid one.
    """
    tokens = [t for t in re.split(r"\s*[:/]\s*", value.strip())]
    if not tokens or any(not t for t in tokens):
        return None
    lowered = [t.lower() for t in tokens]
    if any(t not in OPENSSL_PQ | OPENSSL_CLASSICAL for t in lowered):
        return None  # unknown name, DEFAULT, or ?/*/- prefixes
    pq = [t for t in tokens if t.lower() in OPENSSL_PQ]
    classical = [t for t in tokens if t.lower() in OPENSSL_CLASSICAL]
    first = [prefer]
    if prefer.lower() != HYBRID.lower():
        first.append(HYBRID)
    first += [t for t in pq if t.lower() not in {f.lower() for f in first}]
    second = list(classical)
    if "x25519" not in lowered:
        second.insert(0, "X25519")
    if not P256_NAMES & set(lowered):
        second.append("P-256")
    # flat: one plain list, for TLS stacks that take OpenSSL's list syntax
    # but not its group tuples (BoringSSL, so Bun, Envoy's string options).
    sep = ":" if flat else " / " if spaced else "/"
    fixed = ":".join(first) + sep + ":".join(second)
    if _norm(fixed) == _norm(value):
        return None
    return fixed


def _norm(value: str) -> str:
    return re.sub(r"\s+", "", value).lower()


# Go crypto/tls CurveID constants (also Traefik curvePreferences names).
GO_PQ = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]
GO_CLASSICAL = ["X25519", "CurveP256", "CurveP384", "CurveP521"]


def fix_name_list(names: list[str], known_pq: list[str], known_classical: list[str],
                  hybrid: str, x25519: str, p256: str,
                  case_insensitive: bool = False) -> list[str] | None:
    """Put the hybrid group first and keep X25519 and P-256 for fallback.

    Works on a flat list of names in the stack's own spelling. Returns None
    if the list already starts with the hybrid group and has both classical
    groups, or if it contains a name pqassay does not know."""
    key = (lambda s: s.lower()) if case_insensitive else (lambda s: s)
    known = {key(n) for n in known_pq + known_classical}
    if not names or any(key(n) not in known for n in names):
        return None
    rest = [n for n in names if key(n) != key(hybrid)]
    fixed = [hybrid] + rest
    keys = {key(n) for n in fixed}
    if key(x25519) not in keys:
        pq_count = sum(1 for n in fixed if key(n) in {key(p) for p in known_pq})
        fixed.insert(pq_count, x25519)
    if key(p256) not in {key(n) for n in fixed}:
        fixed.append(p256)
    if fixed == names:
        return None
    return fixed


# OpenSSH key exchange names.
SSH_HYBRID = "mlkem768x25519-sha256"
SSH_SNTRUP = "sntrup761x25519-sha512@openssh.com"
SSH_PQ = {"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384",
          "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}
SSH_ECDH = {"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384", "ecdh-sha2-nistp521"}
SSH_NAME_RE = re.compile(r"[a-z0-9][a-z0-9@._-]*")


def fix_ssh_kex(value: str) -> str | None:
    """Hybrid ML-KEM first, then the other post-quantum methods (sntrup761
    added if missing), then the classical ones; curve25519-sha256 added when
    no ECDH fallback is left."""
    if not value or value[0] in "+-^":
        return None  # relative to the default list: leave alone
    names = value.split(",")
    if any(not SSH_NAME_RE.fullmatch(n) for n in names):
        return None
    pq = [n for n in names if n in SSH_PQ and n != SSH_HYBRID]
    if not any(n.startswith("sntrup761x25519-sha512") for n in pq):
        # Post-quantum for OpenSSH 8.5-9.8 clients, which lack ML-KEM. The
        # @openssh.com name is the one every OpenSSH since 8.5 knows.
        pq.append(SSH_SNTRUP)
    classical = [n for n in names if n not in SSH_PQ]
    if not any(n in SSH_ECDH for n in classical):
        classical = ["curve25519-sha256", "curve25519-sha256@libssh.org"] + classical
    fixed = ",".join([SSH_HYBRID] + pq + classical)
    return None if fixed == value else fixed


# --------------------------------------------------------------------------
# Line templates
# --------------------------------------------------------------------------

# A template looks at one line (with the whole file for context) and returns
# (first line index, last line index, replacement lines, explanation) or None.
Match = tuple[int, int, list[str], str]
Template = Callable[..., "Match | None"]

COMMENT_PREFIXES = ("#", "//", "/*", "*", ";", "--", "%")


def _is_comment(line: str) -> bool:
    stripped = line.lstrip()
    if re.match(r"#\s*define\s", stripped):
        return False  # C preprocessor, not a shell or config comment
    if stripped.startswith("//go:debug "):
        return False  # a Go build directive, not a comment
    return stripped.startswith(COMMENT_PREFIXES)


def _openssl_value_line(regex: re.Pattern, explanation: str,
                        quote_always: bool = False, quote_char: str = '"') -> Template:
    """Lines of the form <prefix><optional quote><OpenSSL group list><same quote><rest>.
    With quote_always, an unquoted value gets quote_char quotes."""
    def template(lines: list[str], i: int, path: Path,
                 prefer: str = HYBRID, flat: bool = False) -> Match | None:
        m = regex.match(lines[i])
        if not m:
            return None
        quote = m.group("q") or ""
        fixed = fix_openssl_groups(m.group("v"), spaced=bool(quote) or quote_always,
                                   prefer=prefer, flat=flat)
        if fixed is None:
            return None
        if quote_always and not quote:
            quote = quote_char
        new = f"{m.group('pre')}{quote}{fixed}{quote}{m.group('post')}"
        return i, i, [new], explanation
    return template


EXPLAIN_OPENSSL = ("Put X25519MLKEM768 first in its own group tuple, so it is preferred and "
                   "its key share is sent, and keep the classical groups (with X25519 and "
                   "P-256) for clients without post-quantum support.")

NGINX = _openssl_value_line(re.compile(
    r'^(?P<pre>\s*ssl_ecdh_curve\s+)(?P<q>"?)(?P<v>[^";\s][^";]*?)(?P=q)(?P<post>\s*;.*)$'),
    "nginx: " + EXPLAIN_OPENSSL, quote_always=True)
NGINX_CONF_COMMAND = _openssl_value_line(re.compile(
    r'^(?P<pre>\s*ssl_conf_command\s+(?:Groups|Curves)\s+)(?P<q>"?)(?P<v>[^";\s][^";]*?)'
    r'(?P=q)(?P<post>\s*;.*)$'), "nginx: " + EXPLAIN_OPENSSL, quote_always=True)
# postgresql.conf (PostgreSQL 18+): ssl_groups = '<OpenSSL group list>'.
# String values with spaces need single quotes there.
_POSTGRES_SSL_GROUPS = _openssl_value_line(re.compile(
    r"^(?P<pre>\s*ssl_groups\s*=?\s*)(?P<q>'?)(?P<v>[^'#\s][^'#]*?)(?P=q)(?P<post>\s*(?:#.*)?)$"),
    "PostgreSQL (18+): " + EXPLAIN_OPENSSL, quote_always=True, quote_char="'")


def _postgres_ssl_groups(lines: list[str], i: int, path: Path,
                         prefer: str = HYBRID, flat: bool = False) -> Match | None:
    if path.suffix.lower() != ".conf" or path.name == "nginx.conf":
        return None
    return _POSTGRES_SSL_GROUPS(lines, i, path, prefer, flat)


# Perl IO::Socket::SSL: SSL_ecdh_curve takes one curve name or, with a ":",
# an OpenSSL group list (SSL_CTX_set1_groups_list). The fixed value always
# has a ":", so it takes the list path.
PERL_ECDH_CURVE = _openssl_value_line(re.compile(
    r"""^(?P<pre>.*\bSSL_ecdh_curve['"]?\s*=>\s*)(?P<q>['"])(?P<v>[^'"\s][^'"]*?)(?P=q)"""
    r"(?P<post>.*)$"),
    "Perl IO::Socket::SSL: " + EXPLAIN_OPENSSL + " Removing SSL_ecdh_curve also works: "
    "OpenSSL 3.5's defaults include the hybrid group.")


NGINX_PROTOCOLS_RE = re.compile(
    r"^(?P<pre>\s*ssl_protocols\s+)(?P<v>[^;]*?)(?P<post>\s*;.*)$")


def _nginx_ssl_protocols(lines: list[str], i: int, path: Path,
                         prefer: str = HYBRID) -> Match | None:
    """nginx ssl_protocols without TLSv1.3 -> add it, keep the rest."""
    m = NGINX_PROTOCOLS_RE.match(lines[i])
    if not m:
        return None
    protocols = m.group("v").split()
    if not protocols or "TLSv1.3" in protocols or any(
            not re.fullmatch(r"SSLv[23]|TLSv1(?:\.[0-3])?", p) for p in protocols):
        return None  # already there, or a variable/unknown token: leave it
    return i, i, [f"{m.group('pre')}{' '.join(protocols + ['TLSv1.3'])}{m.group('post')}"], (
        "nginx: post-quantum key exchange exists only in TLS 1.3, and ssl_protocols leaves "
        "it out. Add TLSv1.3; the versions already listed keep working for older clients.")


# Hybrid key exchange needs TLS 1.3: a TLS 1.2 maximum turns it off for every
# client, whatever the group list says.
OPENSSL_MAX_PROTO_RE = re.compile(
    r"^(?P<pre>.*\bSSL(?:_CTX)?_set_max_proto_version\s*\(\s*[^,]+?,\s*)"
    r"(?:TLS1_2_VERSION|TLS1_1_VERSION|TLS1_VERSION)(?P<post>\s*\).*)$")
C_SOURCE_SUFFIXES = {".c", ".h", ".cc", ".cpp", ".hpp"}


def _openssl_max_proto_version(lines: list[str], i: int, path: Path,
                               prefer: str = HYBRID) -> Match | None:
    if path.suffix.lower() not in C_SOURCE_SUFFIXES:
        return None
    m = OPENSSL_MAX_PROTO_RE.match(lines[i])
    if not m:
        return None
    return i, i, [f"{m.group('pre')}TLS1_3_VERSION{m.group('post')}"], (
        "OpenSSL: post-quantum key exchange needs TLS 1.3, and this caps the connection at "
        "an older version. Allow TLS 1.3; the minimum version still lets TLS 1.2 clients in.")


def _apache(lines: list[str], i: int, path: Path,
            prefer: str = HYBRID, flat: bool = False) -> Match | None:
    m = re.match(r'^(?P<pre>\s*SSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+)'
                 r'(?:"(?P<qv>[^"]+)"|(?P<v>[^\s"]+))(?P<post>.*)$', lines[i])
    if not m:
        return None
    fixed = fix_openssl_groups(m.group("qv") or m.group("v"), prefer=prefer, flat=flat)
    if fixed is None:
        return None
    return i, i, [f'{m.group("pre")}"{fixed}"{m.group("post")}'], \
        "Apache mod_ssl: " + EXPLAIN_OPENSSL


def _haproxy(lines: list[str], i: int, path: Path,
             prefer: str = HYBRID, flat: bool = False) -> Match | None:
    line = lines[i]
    m = (re.match(r'^(?P<pre>\s*ssl-default-(?:bind|server)-curves\s+)(?P<v>\S+)(?P<post>.*)$',
                  line)
         or re.match(r'^(?P<pre>\s*(?:bind|server|default-server)\s.*?\scurves\s+)(?P<v>[^\s"]+)'
                     r'(?P<post>.*)$', line))
    if not m:
        return None
    fixed = fix_openssl_groups(m.group("v"), spaced=False, prefer=prefer, flat=flat)
    if fixed is None:
        return None
    explanation = EXPLAIN_OPENSSL
    if re.match(r"\s*(?:ssl-default-server-curves|server|default-server)\s", line):
        # Settings for HAProxy's connections to its backend servers.
        explanation = explanation.replace("for clients without", "for backend servers without")
    return i, i, [f"{m.group('pre')}{fixed}{m.group('post')}"], "HAProxy: " + explanation


def _openssl_cnf(lines: list[str], i: int, path: Path,
                 prefer: str = HYBRID, flat: bool = False) -> Match | None:
    if path.suffix.lower() not in (".cnf", ".conf", ".cfg") or path.name == "nginx.conf":
        return None
    m = re.match(r'^(?P<pre>\s*(?:Groups|Curves)\s*=\s*)(?P<v>[^#\s][^#]*?)(?P<post>\s*(?:#.*)?)$',
                 lines[i])
    if not m:
        return None
    fixed = fix_openssl_groups(m.group("v"), prefer=prefer, flat=flat)
    if fixed is None:
        return None
    return i, i, [f"{m.group('pre')}{fixed}{m.group('post')}"], \
        "OpenSSL configuration: " + EXPLAIN_OPENSSL


# A quoted OpenSSL group list in source code: C/C++ macros and
# SSL_CTX_set1_groups_list calls, Node's ecdhCurve, Python's set_groups,
# Ruby's ecdh_curves= and DEFAULT_ECDH_CURVE.
SOURCE_LIST_RE = re.compile(
    r'^(?P<pre>.*?(?:#define\s+\w*(?:GROUP|CURVE)\w*\s+'
    r'|set1_(?:groups|curves)_list\s*\([^,()]+,\s*'
    r'|\becdhCurve\s*[:=]\s*'
    r'|DEFAULT_ECDH_CURVE\s*=\s*'
    r'|\.set_groups\s*\(\s*'
    r'|\.ecdh_curves\s*=\s*))'
    r'(?P<q>["\'`])(?P<v>[^"\'`]+)(?P=q)(?P<post>.*)$')


def _source_list(lines: list[str], i: int, path: Path,
                 prefer: str = HYBRID, flat: bool = False) -> Match | None:
    m = SOURCE_LIST_RE.match(lines[i])
    if not m:
        return None
    fixed = fix_openssl_groups(m.group("v"), prefer=prefer, flat=flat)
    if fixed is None:
        return None
    q = m.group("q")
    return i, i, [f"{m.group('pre')}{q}{fixed}{q}{m.group('post')}"], EXPLAIN_OPENSSL


def _python_set_ecdh_curve(lines: list[str], i: int, path: Path,
                           prefer: str = HYBRID, flat: bool = False) -> Match | None:
    """ssl.SSLContext.set_ecdh_curve takes a single curve and replaces the
    whole group list; set_groups (Python 3.15) takes an OpenSSL list."""
    if path.suffix != ".py":
        return None
    m = re.match(r'^(?P<pre>.*?\.)set_ecdh_curve\(\s*(?P<q>["\'])(?P<v>[\w-]+)(?P=q)\s*\)'
                 r'(?P<post>.*)$', lines[i])
    if not m:
        return None
    fixed = fix_openssl_groups(m.group("v"), prefer=prefer, flat=flat)
    if fixed is None:
        return None
    q = m.group("q")
    return i, i, [f"{m.group('pre')}set_groups({q}{fixed}{q}){m.group('post')}"], (
        "Python ssl: set_ecdh_curve() replaces all groups with one curve. set_groups() "
        "(Python 3.15+) takes an OpenSSL group list; " + EXPLAIN_OPENSSL[0].lower()
        + EXPLAIN_OPENSSL[1:])


PYTHON_MAX_VERSION_RE = re.compile(
    r"^(?P<pre>.*\.maximum_version\s*=\s*(?:ssl\.)?TLSVersion\.)"
    r"(?:TLSv1_2|TLSv1_1|TLSv1)(?P<post>\b.*)$")


def _python_max_version(lines: list[str], i: int, path: Path,
                        prefer: str = HYBRID) -> Match | None:
    """ssl.SSLContext.maximum_version below TLS 1.3 -> TLSv1_3."""
    if path.suffix != ".py":
        return None
    m = PYTHON_MAX_VERSION_RE.match(lines[i])
    if not m:
        return None
    return i, i, [f"{m.group('pre')}TLSv1_3{m.group('post')}"], (
        "Python ssl: post-quantum key exchange exists only in TLS 1.3, and maximum_version "
        "caps the connection below it. Allow TLS 1.3, or leave maximum_version unset; "
        "minimum_version still lets older clients in.")


def _caddy(lines: list[str], i: int, path: Path,
           prefer: str = HYBRID) -> Match | None:
    if path.name != "Caddyfile" and path.suffix != ".caddyfile":
        return None
    m = re.match(r'^(?P<pre>\s*curves\s+)(?P<v>[a-z0-9_ \t]+?)(?P<post>\s*)$', lines[i])
    if not m:
        return None
    fixed = fix_name_list(m.group("v").split(), ["x25519mlkem768"],
                          ["x25519", "secp256r1", "secp384r1", "secp521r1"],
                          "x25519mlkem768", "x25519", "secp256r1")
    if fixed is None:
        return None
    return i, i, [f"{m.group('pre')}{' '.join(fixed)}{m.group('post')}"], (
        "Caddy: add x25519mlkem768 first and keep x25519 and secp256r1 for older clients. "
        "Deleting the curves line also works on Caddy 2.10 and later.")


ENVOY_NAMES = (["X25519MLKEM768"], ["X25519", "P-256", "P-384", "P-521"])


def _envoy(lines: list[str], i: int, path: Path,
           prefer: str = HYBRID) -> Match | None:
    if path.suffix.lower() not in (".yaml", ".yml", ".json"):
        return None
    m = re.match(r'^(?P<pre>\s*"?ecdh_curves"?\s*:\s*\[)(?P<v>[^\]]*)(?P<post>\].*)$', lines[i])
    if not m:
        return None
    raw = [t.strip() for t in m.group("v").split(",")]
    quote = '"' if any(t.startswith('"') for t in raw) else ""
    names = [t.strip('"\'') for t in raw]
    fixed = fix_name_list(names, *ENVOY_NAMES, "X25519MLKEM768", "X25519", "P-256")
    if fixed is None:
        return None
    body = ", ".join(f"{quote}{n}{quote}" for n in fixed)
    return i, i, [f"{m.group('pre')}{body}{m.group('post')}"], (
        "Envoy: add X25519MLKEM768 first (BoringSSL, Envoy 1.40+), keep X25519 and P-256. "
        "Removing ecdh_curves also works from Envoy 1.40, whose defaults include it.")


def _go_curve_preferences(lines: list[str], i: int, path: Path,
                          prefer: str = HYBRID) -> Match | None:
    if path.suffix != ".go":
        return None
    m = re.match(r'^(?P<pre>.*\bCurvePreferences\s*(?::|=)\s*\[\]tls\.CurveID\{)(?P<v>[^}]*)'
                 r'(?P<post>\}.*)$', lines[i])
    if not m:
        return None
    raw = [t.strip() for t in m.group("v").split(",") if t.strip()]
    if any(not t.startswith("tls.") for t in raw):
        return None
    fixed = fix_name_list([t[4:] for t in raw], GO_PQ, GO_CLASSICAL,
                          "X25519MLKEM768", "X25519", "CurveP256")
    if fixed is None:
        return None
    body = ", ".join(f"tls.{n}" for n in fixed)
    return i, i, [f"{m.group('pre')}{body}{m.group('post')}"], (
        "Go crypto/tls: add tls.X25519MLKEM768 first (Go 1.24+). Leaving CurvePreferences "
        "unset also works: Go's defaults include it.")


# Go takes its default GODEBUG settings from the main module's go line, not
# from the toolchain: tlsmlkem (X25519MLKEM768 in the default curves)
# defaults to 1 only for go 1.24 and later. https://go.dev/doc/godebug
GO_TLSMLKEM_SINCE = (1, 24)
GO_LINE_RE = re.compile(r"^go\s+(?P<major>\d+)\.(?P<minor>\d+)(?:\.\d+|rc\d+)?\s*(?://.*)?$")
GODEBUG_OFF_RE = re.compile(
    r"^(?P<pre>\s*(?:godebug\s+|//go:debug\s+)?(?:\S+=\S+\s*,\s*)*)tlsmlkem=0(?P<post>\b.*)$")
EXPLAIN_GO_MOD = (
    "Go crypto/tls: this module's go line is older than 1.24, so Go keeps tlsmlkem=0 and "
    "leaves X25519MLKEM768 out of the default curves even when built by a newer toolchain. "
    "The godebug line turns it on for this module only. Raising the go line to 1.24 or later "
    "also works, but changes every other GODEBUG default too.")
EXPLAIN_GO_DEBUG = (
    "Go crypto/tls: tlsmlkem=0 removes X25519MLKEM768 from the default curves (Go 1.24+). "
    "Set it to 1, or delete the setting.")


def _go_mod_tlsmlkem(lines: list[str], i: int, path: Path,
                     prefer: str = HYBRID) -> Match | None:
    """go.mod: a go line older than 1.24 with no tlsmlkem setting -> add
    "godebug tlsmlkem=1"; an explicit tlsmlkem=0 (go.mod godebug or a
    //go:debug directive in a .go file) -> tlsmlkem=1."""
    if path.name != "go.mod" and path.suffix != ".go":
        return None
    line = lines[i]
    off = GODEBUG_OFF_RE.match(line)
    if off and (path.name == "go.mod" or line.lstrip().startswith("//go:debug")):
        if path.name == "go.mod" and not _in_godebug(lines, i):
            return None
        return i, i, [f"{off.group('pre')}tlsmlkem=1{off.group('post')}"], EXPLAIN_GO_DEBUG
    if path.name != "go.mod":
        return None
    m = GO_LINE_RE.match(line.strip())
    if not m or (int(m.group("major")), int(m.group("minor"))) >= GO_TLSMLKEM_SINCE:
        return None
    if any("tlsmlkem" in other.split("//", 1)[0] for other in lines):
        return None  # an explicit setting wins over the go line; see above
    return i, i, [line, "", "// X25519MLKEM768 in crypto/tls defaults (on by default from go 1.24).",
                  "godebug tlsmlkem=1"], EXPLAIN_GO_MOD


def _in_godebug(lines: list[str], i: int) -> bool:
    """Whether go.mod line i is a godebug directive or inside a godebug block."""
    if re.match(r"^\s*godebug\s+\S", lines[i]):
        return True
    for j in range(i - 1, -1, -1):
        stripped = lines[j].strip()
        if stripped.startswith(")"):
            return False
        if re.match(r"^godebug\s*\($", stripped):
            return True
    return False


GO_MAX_VERSION_RE = re.compile(
    r"^(?P<pre>.*\bMaxVersion\s*(?::|=)\s*tls\.)VersionTLS1[012](?P<post>\b.*)$")


def _go_max_version(lines: list[str], i: int, path: Path,
                    prefer: str = HYBRID) -> Match | None:
    """Go tls.Config MaxVersion below TLS 1.3 -> tls.VersionTLS13."""
    if path.suffix != ".go":
        return None
    m = GO_MAX_VERSION_RE.match(lines[i])
    if not m:
        return None
    return i, i, [f"{m.group('pre')}VersionTLS13{m.group('post')}"], (
        "Go crypto/tls: post-quantum key exchange exists only in TLS 1.3, and MaxVersion caps "
        "the connection below it. Allow TLS 1.3, or leave MaxVersion unset; MinVersion still "
        "lets older clients in.")


def _traefik(lines: list[str], i: int, path: Path,
             prefer: str = HYBRID) -> Match | None:
    """Traefik dynamic configuration: curvePreferences as a YAML block list,
    a YAML flow list or a TOML array."""
    if path.suffix.lower() not in (".yaml", ".yml", ".toml"):
        return None
    line = lines[i]
    m = re.match(r'^(?P<pre>\s*curvePreferences\s*(?::|=)\s*\[)(?P<v>[^\]]*)(?P<post>\].*)$', line)
    if m:
        raw = [t.strip() for t in m.group("v").split(",") if t.strip()]
        quote = '"' if any(t.startswith('"') for t in raw) else ""
        fixed = fix_name_list([t.strip('"\'') for t in raw], GO_PQ, GO_CLASSICAL,
                              "X25519MLKEM768", "X25519", "CurveP256")
        if fixed is None:
            return None
        body = ", ".join(f"{quote}{n}{quote}" for n in fixed)
        return i, i, [f"{m.group('pre')}{body}{m.group('post')}"], EXPLAIN_TRAEFIK
    m = re.match(r'^(?P<indent>\s*)curvePreferences\s*:\s*(#.*)?$', line)
    if not m:
        return None
    items = []
    j = i + 1
    item_re = re.compile(r'^(?P<indent>\s*)-\s+(?P<q>["\']?)(?P<v>\w+)(?P=q)\s*$')
    while j < len(lines):
        im = item_re.match(lines[j])
        if not im:
            break
        items.append(im)
        j += 1
    if not items:
        return None
    fixed = fix_name_list([im.group("v") for im in items], GO_PQ, GO_CLASSICAL,
                          "X25519MLKEM768", "X25519", "CurveP256")
    if fixed is None:
        return None
    indent, quote = items[0].group("indent"), items[0].group("q")
    new = [line] + [f"{indent}- {quote}{n}{quote}" for n in fixed]
    return i, j - 1, new, EXPLAIN_TRAEFIK


EXPLAIN_TRAEFIK = ("Traefik: add X25519MLKEM768 first and keep X25519 and CurveP256 for older "
                   "clients. Deleting curvePreferences also works: Go's defaults include it.")

JAVA_NAMES = (["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"],
              ["x25519", "x448", "secp256r1", "secp384r1", "secp521r1", "ffdhe2048",
               "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192"])


def _java_named_groups(lines: list[str], i: int, path: Path,
                       prefer: str = HYBRID) -> Match | None:
    m = (re.match(r'^(?P<pre>.*-Djdk\.tls\.namedGroups=)(?P<q>["\']?)(?P<v>[\w,]+)(?P=q)'
                  r'(?P<post>.*)$', lines[i])
         or re.match(r'^(?P<pre>.*jdk\.tls\.namedGroups["\']\s*,\s*)(?P<q>["\'])(?P<v>[\w,\s]+)'
                     r'(?P=q)(?P<post>.*)$', lines[i])
         or re.match(r'^(?P<pre>\s*jdk\.tls\.namedGroups\s*=\s*)(?P<q>)(?P<v>[\w,\s]+?)(?P=q)'
                     r'(?P<post>\s*)$', lines[i]))
    if not m:
        return None
    names = [n.strip() for n in m.group("v").split(",") if n.strip()]
    fixed = fix_name_list(names, *JAVA_NAMES, "X25519MLKEM768", "x25519", "secp256r1",
                          case_insensitive=True)
    if fixed is None:
        return None
    q = m.group("q")
    return i, i, [f"{m.group('pre')}{q}{','.join(fixed)}{q}{m.group('post')}"], (
        "Java (JSSE): add X25519MLKEM768 first (JDK 25.0.5+ / 27) and keep x25519 and "
        "secp256r1. Removing jdk.tls.namedGroups also works on those JDKs.")


ERLANG_NAMES = (["x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024"],
                ["x25519", "x448", "secp256r1", "secp384r1", "secp521r1", "ffdhe2048",
                 "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192"])


def _erlang_supported_groups(lines: list[str], i: int, path: Path,
                             prefer: str = HYBRID) -> Match | None:
    if path.suffix not in (".ex", ".exs", ".erl", ".config", ".hrl"):
        return None
    m = re.match(r'^(?P<pre>.*\bsupported_groups(?::\s*|\s*,\s*)\[)(?P<v>[^\]]*)(?P<post>\].*)$',
                 lines[i])
    if not m:
        return None
    raw = [t.strip() for t in m.group("v").split(",") if t.strip()]
    colon = ":" if raw and raw[0].startswith(":") else ""
    fixed = fix_name_list([t.lstrip(":") for t in raw], *ERLANG_NAMES, "x25519mlkem768",
                          "x25519", "secp256r1")
    if fixed is None:
        return None
    body = ", ".join(f"{colon}{n}" for n in fixed)
    return i, i, [f"{m.group('pre')}{body}{m.group('post')}"], (
        "Erlang/OTP ssl: add x25519mlkem768 first (OTP 28+) and keep x25519 and secp256r1.")


def _ssh_kex(lines: list[str], i: int, path: Path,
             prefer: str = HYBRID) -> Match | None:
    m = (re.match(r'^(?P<pre>\s*KexAlgorithms(?:\s+|\s*=\s*))(?P<v>[^\s#"]+)(?P<post>.*)$',
                  lines[i])
         or re.match(r'^(?P<pre>.*-o\s*["\']?KexAlgorithms=)(?P<v>[^\s"\']+)(?P<post>.*)$',
                     lines[i]))
    if not m:
        return None
    fixed = fix_ssh_kex(m.group("v"))
    if fixed is None:
        return None
    return i, i, [f"{m.group('pre')}{fixed}{m.group('post')}"], (
        "OpenSSH: put mlkem768x25519-sha256 first (OpenSSH 9.9+), keep sntrup761x25519 "
        "for OpenSSH 8.5-9.8 peers and an ECDH method (curve25519-sha256) for peers "
        "without post-quantum key exchange.")


TLS_TEMPLATES: dict[str, Template] = {
    "nginx-ssl-ecdh-curve": NGINX,
    "nginx-ssl-conf-command": NGINX_CONF_COMMAND,
    "apache-sslopensslconfcmd": _apache,
    "haproxy-curves": _haproxy,
    "openssl-cnf-groups": _openssl_cnf,
    "openssl-source-group-list": _source_list,
    "python-set-ecdh-curve": _python_set_ecdh_curve,
    "python-max-version": _python_max_version,
    "perl-ssl-ecdh-curve": PERL_ECDH_CURVE,
    "openssl-max-proto-version": _openssl_max_proto_version,
    "nginx-ssl-protocols": _nginx_ssl_protocols,
    "caddy-curves": _caddy,
    "envoy-ecdh-curves": _envoy,
    "go-curve-preferences": _go_curve_preferences,
    "go-mod-tlsmlkem": _go_mod_tlsmlkem,


    "go-max-version": _go_max_version,
    "traefik-curve-preferences": _traefik,
    "java-named-groups": _java_named_groups,
    "erlang-supported-groups": _erlang_supported_groups,
    "postgres-ssl-groups": _postgres_ssl_groups,
}
SSH_TEMPLATES: dict[str, Template] = {"openssh-kexalgorithms": _ssh_kex}
# Templates that write an OpenSSL group list, which can put a policy group
# first (see fix_openssl_groups).
OPENSSL_LIST_TEMPLATES = {"nginx-ssl-ecdh-curve", "nginx-ssl-conf-command",
                          "apache-sslopensslconfcmd", "haproxy-curves", "openssl-cnf-groups",
                          "openssl-source-group-list", "python-set-ecdh-curve",
                          "postgres-ssl-groups", "perl-ssl-ecdh-curve"}


# --------------------------------------------------------------------------
# Finding changes
# --------------------------------------------------------------------------

def _source_files(root: Path, extra: Callable[[Path], bool] = lambda path: False):
    """Files worth searching under root, like find_config_hints: no symlinks,
    nothing under .git, only known suffixes (or files extra accepts), at
    most 512 KiB."""
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file() or ".git" in path.parts:
            continue
        if any(parent.is_symlink() for parent in path.parents if pqassay._inside(parent, root)):
            continue
        if (path.suffix.lower() not in pqassay.HINT_FILE_SUFFIXES | {".config", ".hrl",
                                                                     ".caddyfile"}
                and path.name not in pqassay.HINT_FILE_NAMES | {"go.mod"} and not extra(path)):
            continue
        try:
            if path.stat().st_size > 512 * 1024:
                continue
        except OSError:
            continue
        yield path


def find_changes_in_file(path: Path, rel: str, templates: dict[str, Template],
                         prefer: str = HYBRID) -> list[Change]:
    """Changes the templates propose for one file. prefer is the group a
    policy requires first; only OpenSSL group lists can express such a
    policy, so with one the other templates are not used."""
    if prefer != HYBRID:
        templates = {k: v for k, v in templates.items() if k in OPENSSL_LIST_TEMPLATES}
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return []
    lines = text.splitlines()
    changes: list[Change] = []
    i = 0
    while i < len(lines):
        if _is_comment(lines[i]):
            i += 1
            continue
        for name, template in templates.items():
            found = template(lines, i, path, prefer=prefer)
            if found:
                start, end, new, explanation = found
                alternative = None
                if name in OPENSSL_LIST_TEMPLATES:
                    flat = template(lines, i, path, prefer=prefer, flat=True)
                    if flat and flat[2] != new:
                        alternative = flat[2]
                changes.append(Change(rel, start + 1, end + 1, lines[start:end + 1], new,
                                      name, explanation, alternative))
                i = end
                break
        i += 1
    return changes


# Failing checks that no key exchange setting can fix: the certificate and
# its chain, the signature schemes, handshake size or time, and session
# resumption.
# The templates only change key exchange settings, so these checks alone
# must not produce suggestions.
NOT_KEY_EXCHANGE = {"cert-fallback", "certificate-chain", "policy-signature", "performance",
                    "session-keys"}


def failing_kinds(result: dict) -> set[str]:
    """"tls" and/or "ssh": which protocol had failing checks that a key
    exchange setting can affect."""
    kinds = set()
    for c in result.get("checks", []):
        if c.get("status") != "fail":
            continue
        if c.get("id", "").split(".", 1)[-1] in NOT_KEY_EXCHANGE:
            continue
        role = c.get("probe", {}).get("role", "")
        kinds.add("ssh" if role.startswith("ssh-") else "kat" if role == "kat" else "tls")
    return kinds


def find_changes(cfg: "pqassay.Config", result: dict) -> list[Change]:
    kinds = failing_kinds(result)
    roles = []
    if "tls" in kinds:
        roles += [(r, TLS_TEMPLATES) for r in (cfg.server, cfg.client) if r is not None]
    if "ssh" in kinds:
        roles += [(r, SSH_TEMPLATES) for r in (cfg.ssh_server, cfg.ssh_client) if r is not None]
    # A prebuilt image (image:) has no source in the checkout to change.
    roles = [(role, templates) for role, templates in roles if role.context is not None]
    changes: list[Change] = []
    seen: set[tuple[str, int]] = set()
    for role, templates in roles:
        for path in _source_files(role.context):
            try:
                rel = path.relative_to(cfg.source_root).as_posix()
            except ValueError:
                continue
            prefer = getattr(role, "require_group", None) or HYBRID
            for change in find_changes_in_file(path, rel, templates, prefer):
                key = (change.path, change.start_line)
                if key not in seen:
                    seen.add(key)
                    changes.append(change)
    for role, _ in roles:
        for change in image_changes(role.dockerfile, cfg.source_root) + \
                pin_changes(role.context, cfg.source_root) + \
                cargo_changes(role.context, role.dockerfile, cfg.source_root):
            key = (change.path, change.start_line)
            if key not in seen:
                seen.add(key)
                changes.append(change)
    return changes[:MAX_CHANGES]


def image_changes(dockerfile: Path, source_root: Path) -> list[Change]:
    """Base image upgrades for the FROM lines of a role's Dockerfile."""
    try:
        if dockerfile.is_symlink():
            return []
        rel = dockerfile.relative_to(source_root).as_posix()
        lines = dockerfile.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError, ValueError):
        return []
    defaults = image_bump.arg_defaults(lines)
    changes = []
    for i, template, new_line, explanation, image in image_bump.find_upgrades(lines):
        lookup = None
        if image.digest:
            tagged = image_bump.ImageRef(image.name, image.tag, None)
            lookup = [f"{name}:{image.tag}" for name in image_bump.lookup_names(
                tagged.name, defaults, pqassay.BASE_REGISTRIES)]
        changes.append(Change(rel, i + 1, i + 1, [lines[i]], [new_line], template,
                              explanation, lookup=lookup))
    return changes


def pin_changes(context: Path, source_root: Path) -> list[Change]:
    """Library upgrades in the pip requirements files of a build context."""
    changes = []
    for path in _source_files(context, lambda p: dep_bump.is_requirements_file(p.name)):
        if not dep_bump.is_requirements_file(path.name):
            continue
        try:
            rel = path.relative_to(source_root).as_posix()
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError, ValueError):
            continue
        for i, template, pending in dep_bump.find_pins(lines):
            library = dep_bump.LIBRARIES[pending["package"]]
            placeholder = dep_bump.render_pin(pending, "<newest>", [])
            changes.append(Change(rel, i + 1, i + 1, [lines[i]], [placeholder], template,
                                  library.explanation, pending=pending))
    return changes


def cargo_changes(context: Path, dockerfile: Path, source_root: Path) -> list[Change]:
    """The rustls ring -> aws-lc-rs switch for each Cargo.toml of a build
    context that selects ring (cargo_bump.py): the manifest line, the
    rustls::crypto::ring paths of the crate's sources and, if the crate has
    a Cargo.lock, a pending lock file change resolved later."""
    try:
        docker_lines = dockerfile.read_text(encoding="utf-8").splitlines() \
            if not dockerfile.is_symlink() else []
    except (OSError, UnicodeDecodeError):
        docker_lines = []
    changes = []
    for manifest in _source_files(context, cargo_bump.is_manifest):
        if not cargo_bump.is_manifest(manifest):
            continue
        try:
            rel = manifest.relative_to(source_root).as_posix()
            lines = manifest.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError, ValueError):
            continue
        found = cargo_bump.manifest_changes(lines)
        if not found:
            continue
        crate = manifest.parent
        group = [Change(rel, i + 1, i + 1, [lines[i]], [new], cargo_bump.TEMPLATE_MANIFEST,
                        cargo_bump.EXPLAIN_MANIFEST) for i, new in found]
        for path in _source_files(crate, lambda p: p.suffix == ".rs"):
            if path.suffix != ".rs":
                continue
            try:
                src_rel = path.relative_to(source_root).as_posix()
                src = path.read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeDecodeError, ValueError):
                continue
            group += [Change(src_rel, i + 1, i + 1, [src[i]], [new], cargo_bump.TEMPLATE_SOURCE,
                             cargo_bump.EXPLAIN_SOURCE) for i, new in cargo_bump.source_changes(src)]
        lock = crate / "Cargo.lock"
        if lock.is_file() and not lock.is_symlink():
            try:
                lock_lines = lock.read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeDecodeError):
                continue
            if not lock_lines:
                continue
            group.append(Change(
                lock.relative_to(source_root).as_posix(), 1, 1, [lock_lines[0]], [lock_lines[0]],
                cargo_bump.TEMPLATE_LOCK, cargo_bump.EXPLAIN_LOCK,
                pending={"kind": "cargo-lock", "manifest": rel, "dir": str(crate),
                         "old": lock_lines,
                         "images": cargo_bump.rust_image(docker_lines,
                                                         pqassay.BASE_REGISTRIES)}))
        changes += group
    return changes


UPGRADE_TEMPLATES = set(image_bump.UPGRADES) | dep_bump.TEMPLATES | cargo_bump.TEMPLATES


def resolve_pins(changes: list[Change],
                 resolve_digest: "Callable[[str], str | None] | None",
                 resolve_pypi: "Callable[[dict], tuple[str, list[str]] | None] | None" = None,
                 resolve_cargo_lock: "Callable[[dict, list[str]], list[str] | None] | None"
                 = None) -> tuple[list[Change], list[str]]:
    """Fill in what upgrades need from a registry: the digest of a pinned
    image, the newest release (and its hashes) of a pinned library, the
    regenerated Cargo.lock of a crate. Returns the changes that could be
    completed and a note for each dropped one."""
    done, dropped = [], []
    failed_manifests: set[str] = set()
    for c in changes:
        if c.pending and c.pending.get("kind") == "cargo-lock":
            hunks = _resolve_cargo_lock(c, changes, resolve_cargo_lock)
            if hunks is None:
                failed_manifests.add(c.pending["manifest"])
                dropped.append(f"{c.path}: could not regenerate the lock file with cargo")
            else:
                done += hunks
            continue
        if c.pending:
            release = resolve_pypi(c.pending) if resolve_pypi else None
            if release:
                version, hashes = release
                done.append(replace(c, new=[dep_bump.render_pin(c.pending, version, hashes)],
                                    pending=None))
            else:
                dropped.append(f"{c.path}:{c.start_line}: could not look up the newest "
                               f"{c.pending['package']} release on PyPI")
            continue
        if not c.lookup:
            done.append(c)
            continue
        digest = None
        for ref in c.lookup:
            digest = resolve_digest(ref) if resolve_digest else None
            if digest:
                break
        if digest and image_bump.DIGEST_RE.fullmatch(digest):
            done.append(replace(c, new=[line.replace(image_bump.DIGEST_PLACEHOLDER, digest)
                                        for line in c.new], lookup=None))
        else:
            dropped.append(f"{c.path}:{c.start_line}: could not look up the digest of "
                           f"{c.lookup[0] if c.lookup else 'the new image'}")
    if failed_manifests:
        # The provider switch only builds with its lock file: drop the whole crate's switch.
        crates = {PurePosixPath(m).parent for m in failed_manifests}
        done = [c for c in done if c.template not in cargo_bump.TEMPLATES
                or not any(PurePosixPath(c.path).is_relative_to(crate) for crate in crates)]
    return done, dropped


def _resolve_cargo_lock(lock: Change, changes: list[Change],
                        resolve: "Callable[[dict, list[str]], list[str] | None] | None"
                        ) -> list[Change] | None:
    """The lock file change of a crate as line range changes, or None."""
    if resolve is None or not lock.pending.get("images"):
        return None
    manifest = lock.pending["manifest"]
    edits = {c.start_line: c.new[0] for c in changes
             if c.path == manifest and c.template == cargo_bump.TEMPLATE_MANIFEST}
    new_lock = resolve(lock.pending, sorted(edits.items()))
    if new_lock is None:
        return None
    old_lock = lock.pending.get("old")
    if old_lock is None:
        return None
    hunks = cargo_bump.lock_hunks(old_lock, new_lock)
    if not hunks:
        return None  # cargo added nothing: the switch would not take effect
    return [replace(lock, start_line=start, end_line=end, old=old, new=new, pending=None)
            for start, end, old, new in hunks]


# --------------------------------------------------------------------------
# Applying and verifying
# --------------------------------------------------------------------------

def apply_changes(root: Path, changes: list[Change]) -> None:
    """Apply changes to the files under root (a copy of the source tree)."""
    by_file: dict[str, list[Change]] = {}
    for c in changes:
        by_file.setdefault(c.path, []).append(c)
    for rel, file_changes in by_file.items():
        path = root / rel
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines()
        # Bottom up, so earlier line numbers stay valid.
        for c in sorted(file_changes, key=lambda c: c.start_line, reverse=True):
            if lines[c.start_line - 1:c.end_line] != c.old:
                raise ValueError(f"{rel}:{c.start_line}: file changed under the fix")
            lines[c.start_line - 1:c.end_line] = c.new
        path.write_text("\n".join(lines) + ("\n" if text.endswith("\n") else ""),
                        encoding="utf-8")


def unified_diff(root: Path, changes: list[Change]) -> str:
    """A patch that `git apply` accepts, against the original files."""
    out: list[str] = []
    by_file: dict[str, list[Change]] = {}
    for c in changes:
        by_file.setdefault(c.path, []).append(c)
    for rel in sorted(by_file):
        old = (root / rel).read_text(encoding="utf-8").splitlines()
        new = list(old)
        for c in sorted(by_file[rel], key=lambda c: c.start_line, reverse=True):
            new[c.start_line - 1:c.end_line] = c.new
        out += difflib.unified_diff(old, new, f"a/{rel}", f"b/{rel}", n=2, lineterm="")
    return "\n".join(out) + "\n"


def _copy_sources(cfg: "pqassay.Config", dst: Path) -> None:
    """Copy what the builds use (each role's build context and Dockerfile) to
    the same relative paths under dst. Symlinks are copied as links, never
    followed; .git is left out."""
    # Roles with a prebuilt image (image:) have nothing to copy; the re-run
    # tests the same image again.
    roles = [r for r in (cfg.server, cfg.client, cfg.ssh_server, cfg.ssh_client, cfg.kat)
             if r is not None and r.context is not None]
    copied: list[Path] = []
    for context in sorted({r.context for r in roles}, key=lambda p: len(p.parts)):
        if any(pqassay._inside(context, done) for done in copied):
            continue
        shutil.copytree(context, dst / context.relative_to(cfg.source_root), symlinks=True,
                        ignore=shutil.ignore_patterns(".git"), dirs_exist_ok=True)
        copied.append(context)
    for role in roles:
        target = dst / role.dockerfile.relative_to(cfg.source_root)
        if not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(role.dockerfile, target, follow_symlinks=False)


def _relocate(cfg: "pqassay.Config", new_root: Path) -> "pqassay.Config":
    def move(role):
        if role is None or role.context is None:
            return role
        return replace(role, context=new_root / role.context.relative_to(cfg.source_root),
                       dockerfile=new_root / role.dockerfile.relative_to(cfg.source_root))
    return replace(cfg, source_root=new_root, server=move(cfg.server), client=move(cfg.client),
                   ssh_server=move(cfg.ssh_server), ssh_client=move(cfg.ssh_client),
                   kat=move(cfg.kat))


def judge(before: dict, after: dict) -> tuple[bool, list[dict]]:
    """Is the fix verified? It is if the run passes and no check that passed
    before is now worse. Returns (verified, per-check outcome)."""
    rank = {"pass": 0, "warn": 1, "fail": 2}
    before_status = {c["id"]: c["status"] for c in before.get("checks", [])}
    outcome = []
    regressed = False
    for c in after.get("checks", []):
        was = before_status.get(c["id"])
        if was is not None and rank.get(c["status"], 2) > rank.get(was, 2):
            regressed = True
        outcome.append({"id": c["id"], "before": was, "after": c["status"]})
    # A check can stop applying with the fix: for example the key share
    # validation checks run only when the client's first key share is
    # X25519MLKEM768. That is acceptable for a check that passed; a check
    # that failed or warned must be seen to pass.
    after_ids = {c["id"] for c in after.get("checks", [])}
    for cid, was in before_status.items():
        if cid not in after_ids:
            outcome.append({"id": cid, "before": was, "after": None})
            if was != "pass":
                regressed = True
    verified = after.get("overall") == "pass" and not regressed
    return verified, outcome


RunChecks = Callable[["pqassay.Config", str], dict]


def propose(cfg: "pqassay.Config", result: dict, run_checks: RunChecks,
            time_left: Callable[[], float | None] = lambda: None,
            estimated_run_s: float = 0.0,
            resolve_digest: Callable[[str], str | None] | None = None,
            resolve_pypi: Callable[[dict], tuple[str, list[str]] | None] | None = None,
            resolve_cargo_lock: Callable[[dict, list], list[str] | None] | None = None
            ) -> dict:
    """The "fixes" entry of the result.

    run_checks(config, tag_suffix) runs every check on a relocated config and
    returns the result; time_left() is the seconds left before the overall
    deadline, or None without one. resolve_digest(name:tag) returns the
    registry digest of an image, for upgraded base images that were pinned.

    Configuration changes are tried first, alone; base image and library
    upgrades are added only if the configuration alone does not verify.
    """
    if result.get("overall") != "fail":
        return {"status": "not-needed"}
    try:
        changes = find_changes(cfg, result)
    except OSError as exc:
        return {"status": "none", "message": f"could not search the sources: {exc}"}
    if not changes:
        if failing_kinds(result) == {"kat"}:
            return {"status": "none",
                    "message": "Known-answer test failures are bugs in the implementation, not "
                               "configuration; pqassay does not suggest fixes for them."}
        return {"status": "none",
                "message": "pqassay found no key exchange setting it knows how to change in "
                           "the application's build context. If the failure comes from the "
                           "TLS or SSH library itself (for example OpenSSL older than 3.5), "
                           "the fix is a newer library or base image."}
    config = [c for c in changes if c.template not in UPGRADE_TEMPLATES]
    images, dropped = resolve_pins([c for c in changes if c.template in UPGRADE_TEMPLATES],
                                   resolve_digest, resolve_pypi, resolve_cargo_lock)
    attempts = []
    if config:
        attempts.append(config)
        if any(c.alternative for c in config):
            attempts.append([replace(c, new=c.alternative, alternative=None,
                                     explanation=c.explanation + FLAT_NOTE)
                             if c.alternative else c for c in config])
    if images:
        attempts.append(config + images)
    if not attempts:
        return {"status": "none", "message": "pqassay found an image or library to upgrade "
                "but " + "; ".join(dropped) + "."}
    fixes: dict = {}
    for number, attempt in enumerate(attempts, start=1):
        fixes = _try(cfg, result, attempt, run_checks, time_left, estimated_run_s)
        fixes["attempt"] = number
        if fixes["status"] in ("verified", "skipped"):
            break
    return fixes


FLAT_NOTE = (" Written as one plain list: the version with group tuples did not pass the "
             "checks, and some TLS libraries, such as BoringSSL, do not accept tuples.")


def _try(cfg: "pqassay.Config", result: dict, changes: list[Change], run_checks: RunChecks,
         time_left: Callable[[], float | None], estimated_run_s: float) -> dict:
    """Verify one set of changes."""
    patch = unified_diff(cfg.source_root, changes)
    entry = {"changes": [{k: v for k, v in asdict(c).items()
                          if k not in ("alternative", "lookup", "pending")} for c in changes],
             "patch": patch}
    left = time_left()
    if left is not None and left < estimated_run_s * 1.2 + SAFETY_MARGIN_S:
        return {**entry, "status": "skipped",
                "message": (f"not enough time left to verify the change ({left:.0f}s left, "
                            f"a run took {estimated_run_s:.0f}s); raise timeout-minutes.")}
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="pqassay-fix-") as tmp:
        root = Path(tmp) / "src"
        try:
            _copy_sources(cfg, root)
            apply_changes(root, changes)
        except (OSError, ValueError, shutil.Error) as exc:
            return {**entry, "status": "none", "message": f"could not apply the change: {exc}"}
        try:
            after = run_checks(_relocate(cfg, root), "fix")
        except (pqassay.ConfigError, pqassay.InfraError) as exc:
            first = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
            return {**entry, "status": "not-verified",
                    "message": f"the changed application could not be checked: {first[:300]}",
                    "verification": {"overall": "error", "checks": [],
                                     "seconds": round(time.monotonic() - started)}}
    verified, outcome = judge(result, after)
    return {**entry, "status": "verified" if verified else "not-verified",
            "verification": {"overall": after.get("overall"), "checks": outcome,
                             "seconds": round(time.monotonic() - started)}}


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------

def render(fixes: dict | None) -> list[str]:
    """Markdown lines for the report, or [] when there is nothing to say."""
    if not fixes or fixes.get("status") in (None, "not-needed"):
        return []
    status = fixes["status"]
    out: list[str] = []
    if status == "verified":
        outcome = fixes["verification"]["checks"]
        changed = sum(1 for c in outcome if c["before"] != "pass" and c["after"] == "pass")
        not_run = [c["id"] for c in outcome if c["after"] is None]
        out += ["### 🔧 Verified fix", "",
                "pqassay applied this change to a copy of the pull request, rebuilt the "
                f"application and ran every check again: all required checks passed "
                f"({changed} check(s) fixed, none got worse). Review it before applying; "
                "pqassay never commits."]
        if not_run:
            out[-1] += (" With the change, these checks no longer applied (they had passed): "
                        + ", ".join(f"`{_id_md(i)}`" for i in not_run[:8]) + ".")
        out.append("")
        # One bullet per file and explanation: a regenerated lock file can
        # change many places for one reason.
        groups: dict[tuple[str, str], list[int]] = {}
        for c in fixes["changes"]:
            groups.setdefault((c["path"], c["explanation"]), []).append(c["start_line"])
        for (path, explanation), starts in groups.items():
            out.append(f"- `{_path_md(path)}` {_lines_md(starts)}: {explanation}")
        out += ["", "Apply it with `git apply` (save the block below as `pqassay-fix.patch`):",
                ""]
        out += _diff_block(fixes["patch"])
        out.append("")
        return out
    out += ["### No verified fix", ""]
    if status == "none":
        out.append(fixes.get("message", "pqassay found nothing to change."))
    elif status == "skipped":
        out.append("pqassay found a change to try but did not verify it: "
                   + fixes.get("message", ""))
    else:
        still = [c["id"] for c in fixes.get("verification", {}).get("checks", [])
                 if c["after"] != "pass" and c["before"] not in ("pass", None)]
        worse = [c["id"] for c in fixes.get("verification", {}).get("checks", [])
                 if c["before"] == "pass" and c["after"] not in ("pass", None)]
        why = fixes.get("message") or "with it, the checks still did not pass"
        details = []
        if still:
            details.append("still failing: " + ", ".join(f"`{_id_md(i)}`" for i in still[:8]))
        if worse:
            details.append("got worse: " + ", ".join(f"`{_id_md(i)}`" for i in worse[:8]))
        out.append(f"pqassay tried a configuration change, but {why}" + (f" ({'; '.join(details)})" if details else "") + ". The "
                   "cause is probably outside the configuration, for example a TLS library "
                   "without post-quantum support.")
    if status in ("skipped", "not-verified") and fixes.get("patch"):
        out += ["", "<details><summary>The change pqassay tried (not verified as a fix; do "
                "not apply blindly)</summary>", ""]
        out += _diff_block(fixes["patch"])
        out.append("</details>")
    out.append("")
    return out


def _lines_md(starts: list[int]) -> str:
    starts = sorted(starts)
    if len(starts) == 1:
        return f"line {starts[0]}"
    if len(starts) <= 4:
        return "lines " + ", ".join(map(str, starts[:-1])) + f" and {starts[-1]}"
    return f"lines {starts[0]} to {starts[-1]} ({len(starts)} places)"


def _diff_block(patch: str) -> list[str]:
    block = pqassay.code_block(patch.splitlines())
    return [block[0] + "diff", *block[1:]]


def _path_md(path: str) -> str:
    return re.sub(r"[^A-Za-z0-9._/@+-]", "?", path)[:200]


def _id_md(check_id: str) -> str:
    return re.sub(r"[^a-z0-9.-]", "?", check_id)[:100]
