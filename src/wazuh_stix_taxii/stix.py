"""STIX 2.1 indicator parsing and STIX Patterning support.

Two layers live here:

1. **Grammar** -- :func:`parse_pattern_ast` implements the STIX 2.1 Patterning
   grammar (OASIS STIX v2.1, section 9).  It validates the complete grammar
   (observation expressions, comparison expressions, boolean/observation
   operators, all comparison operators, ``NOT``, ``EXISTS``, qualifiers
   ``WITHIN``/``REPEATS``/``START``/``STOP``, literals including
   ``h'..'``/``b'..'``/``t'..'``) and raises :class:`PatternSyntaxError` for
   invalid patterns.  This is the conformance layer: a pattern must parse
   exactly like the official grammar before anything is stored.

2. **Matching projection** -- Wazuh matches alerts against flat IOC values
   (CDB lists / SQLite lookups), so :func:`classify_pattern` projects a valid
   pattern onto the set of observables that can be matched safely:
   equality/``ISSUBSET``/``IN`` over ``ipv4-addr:value``, ``ipv6-addr:value``,
   ``domain-name:value``, ``url:value``, ``email-addr:value``,
   ``file:hashes.*`` and ``x509-certificate:hashes.*``, combined only with
   ``OR``.  Compound patterns (``AND``/``FOLLOWEDBY``/qualifiers/negation/
   range operators) are *valid STIX* but are reported as unmatchable rather
   than silently over-matched -- see ``docs/STIX-COMPLIANCE.md``.

References:
* STIX 2.1 specification: https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html
* STIX 2.1 Patterning: section 9 (including 9.6 comparison operators)
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------
class PatternError(ValueError):
    """Base class for pattern/value errors."""


class PatternSyntaxError(PatternError):
    """Raised when a pattern violates the STIX 2.1 Patterning grammar."""

    def __init__(self, message: str, position: Optional[int] = None, pattern: str = ""):
        self.position = position
        self.pattern = pattern
        if position is not None:
            snippet = pattern[max(0, position - 25) : position + 25]
            message = f"{message} (at position {position}: ...{snippet}...)"
        super().__init__(message)


# ---------------------------------------------------------------------------
# Public AST / result objects
# ---------------------------------------------------------------------------
@dataclass
class Comparison:
    """A single STIX Patterning prop test (comparison expression leaf)."""

    object_type: str
    path: str
    operator: str  # =, !=, <, <=, >, >=, IN, LIKE, MATCHES, ISSUBSET, ISSUPERSET, EXISTS
    negated: bool = False
    value: Any = None
    values: Optional[List[Any]] = None
    path_steps: List[str] = field(default_factory=list)

    def __str__(self) -> str:  # pragma: no cover - debugging aid
        op = ("NOT " if self.negated else "") + self.operator
        if self.values is not None:
            return f"{self.path} {op} {self.values!r}"
        return f"{self.path} {op} {self.value!r}"


@dataclass
class Pattern:
    """Parsed STIX pattern (structural view used for conformance/inspection)."""

    text: str
    kind: str  # "simple" | "or" | "compound"
    comparisons: List[Comparison] = field(default_factory=list)
    qualifiers: List[str] = field(default_factory=list)
    observation_operators: List[str] = field(default_factory=list)

    def __str__(self) -> str:  # pragma: no cover - debugging aid
        return self.text


@dataclass
class PatternClassification:
    """Result of projecting a STIX pattern onto flat matchable observables."""

    matchable: bool
    reason: str
    observables: List[Tuple[str, str]] = field(default_factory=list)
    ast: Optional[Pattern] = None


# ---------------------------------------------------------------------------
# STIX 2.1 pattern grammar parser
# ---------------------------------------------------------------------------
_OBSERVATION_OPERATORS = ("FOLLOWEDBY", "AND", "OR")  # precedence low -> high
_COMPARISON_OPERATORS = ("=", "!=", "<", "<=", ">", ">=")
_KEYWORDS = {
    "AND",
    "OR",
    "NOT",
    "FOLLOWEDBY",
    "LIKE",
    "MATCHES",
    "ISSUPERSET",
    "ISSUBSET",
    "EXISTS",
    "IN",
    "START",
    "STOP",
    "SECONDS",
    "TRUE",
    "FALSE",
    "WITHIN",
    "REPEATS",
    "TIMES",
}
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
# Official grammar: IntPosLiteral '+ '? ('0' | [1-9][0-9]*), IntNegLiteral '-' (...),
# FloatPosLiteral '+'? [0-9]* '.' [0-9]+, FloatNegLiteral '-' [0-9]* '.' [0-9]+.
_INT_RE = re.compile(r"[+-]?(?:0|[1-9][0-9]*)")
_FLOAT_RE = re.compile(r"[+-]?(?:[0-9]*\.[0-9]+)")
# Official grammar: YYYY-MM-DD THH:MM:SS(.fraction)? Z with range-checked fields
# (seconds 60 allowed for leap seconds; the grammar does not validate calendar days).
_TIMESTAMP_RE = re.compile(
    r"^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])"
    r"T(?:[01][0-9]|2[0-3]):[0-5][0-9]:(?:[0-5][0-9]|60)(?:\.[0-9]+)?Z$"
)
_HEX_LITERAL_RE = re.compile(r"^[0-9A-Fa-f]*$")
# Official grammar Base64Literal: length multiple of 4, valid alphabet/padding.
_BASE64_RE = re.compile(
    r"^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$"
)
_OPERATOR_ALIASES = {"==": "=", "<>": "!=", "<=": "<=", ">=": ">=", "!=": "!="}


@dataclass
class _Token:
    kind: str
    value: Any
    pos: int


def _tokenize(pattern: str) -> List[_Token]:
    tokens: List[_Token] = []
    index = 0
    length = len(pattern)
    while index < length:
        char = pattern[index]
        if char.isspace():
            index += 1
            continue
        # Whitespace and comments are skipped by the official grammar
        # (COMMENT: /* ... */, LINE_COMMENT: // ...).
        if char == "/" and pattern.startswith("/*", index):
            closing = pattern.find("*/", index + 2)
            if closing == -1:
                raise PatternSyntaxError("unterminated block comment", index, pattern)
            index = closing + 2
            continue
        if char == "/" and pattern.startswith("//", index):
            newline = pattern.find("\n", index + 2)
            index = length if newline == -1 else newline + 1
            continue
        # Numeric literals (grammar: optional +/- sign; floats may start with '.').
        if char.isdigit() or char in "+-" or (
            char == "." and index + 1 < length and pattern[index + 1].isdigit()
        ):
            match = _FLOAT_RE.match(pattern, index)
            if match:
                tokens.append(_Token("NUMBER", float(match.group(0)), index))
                index = match.end()
                continue
            match = _INT_RE.match(pattern, index)
            if match:
                tokens.append(_Token("NUMBER", int(match.group(0)), index))
                index = match.end()
                continue
            raise PatternSyntaxError("invalid numeric literal", index, pattern)
        if char in "[]().,:*":
            tokens.append(_Token(char, char, index))
            index += 1
            continue
        if char == "'":
            value, end = _read_string_literal(pattern, index)
            tokens.append(_Token("STRING", value, index))
            index = end
            continue
        if char in "hbt" and index + 1 < length and pattern[index + 1] == "'":
            prefix = char
            value, end = _read_string_literal(pattern, index + 1)
            if prefix == "h":
                if len(value) % 2 != 0 or not _HEX_LITERAL_RE.match(value):
                    raise PatternSyntaxError("invalid hex literal", index, pattern)
                tokens.append(_Token("HEX", value, index))
            elif prefix == "b":
                if (
                    not value
                    or len(value) % 4 != 0
                    or not _BASE64_RE.match(value)
                ):
                    raise PatternSyntaxError("invalid base64 binary literal", index, pattern)
                tokens.append(_Token("BINARY", value, index))
            else:
                if not _TIMESTAMP_RE.match(value):
                    raise PatternSyntaxError("invalid timestamp literal", index, pattern)
                tokens.append(_Token("TIMESTAMP", value, index))
            index = end
            continue
        if char in "<>!=":
            two = pattern[index : index + 2]
            if two in _OPERATOR_ALIASES:
                tokens.append(_Token("OP", _OPERATOR_ALIASES[two], index))
                index += 2
                continue
            if char in "<>":
                tokens.append(_Token("OP", char, index))
                index += 1
                continue
            if char == "=":
                tokens.append(_Token("OP", "=", index))
                index += 1
                continue
            raise PatternSyntaxError("unexpected '!'", index, pattern)
        match = _IDENT_RE.match(pattern, index)
        if match:
            text = match.group(0)
            if text == "true":
                tokens.append(_Token("BOOL", True, index))
            elif text == "false":
                tokens.append(_Token("BOOL", False, index))
            elif text in _KEYWORDS:
                tokens.append(_Token("KEYWORD", text, index))
            else:
                tokens.append(_Token("IDENT", text, index))
            index = match.end()
            continue
        raise PatternSyntaxError(f"unexpected character {char!r}", index, pattern)
    tokens.append(_Token("EOF", None, length))
    return tokens


def _read_string_literal(pattern: str, start: int) -> Tuple[str, int]:
    """Read a STIX string literal starting at a single quote; return (value, end)."""
    assert pattern[start] == "'"
    chars: List[str] = []
    index = start + 1
    while index < len(pattern):
        char = pattern[index]
        if char == "\\":
            if index + 1 >= len(pattern):
                raise PatternSyntaxError("unterminated string literal", start, pattern)
            escaped = pattern[index + 1]
            if escaped not in ("'", "\\"):
                raise PatternSyntaxError(
                    "invalid escape sequence (only \\' and \\\\ are allowed)",
                    index,
                    pattern,
                )
            chars.append(escaped)
            index += 2
            continue
        if char == "'":
            return "".join(chars), index + 1
        if char in "\r\n":
            raise PatternSyntaxError("unterminated string literal", start, pattern)
        chars.append(char)
        index += 1
    raise PatternSyntaxError("unterminated string literal", start, pattern)


class _Parser:
    """Recursive-descent parser for the STIX 2.1 Patterning grammar."""

    def __init__(self, tokens: List[_Token], text: str):
        self.tokens = tokens
        self.text = text
        self.index = 0
        self.qualifiers: List[str] = []
        self.observation_operators: List[str] = []
        self.comparisons: List[Comparison] = []

    # -- token helpers ----------------------------------------------------
    @property
    def current(self) -> _Token:
        return self.tokens[self.index]

    def advance(self) -> _Token:
        token = self.tokens[self.index]
        self.index += 1
        return token

    def error(self, message: str) -> PatternSyntaxError:
        return PatternSyntaxError(message, self.current.pos, self.text)

    def match(self, kind: str, value: Any = None) -> Optional[_Token]:
        token = self.current
        if token.kind != kind:
            return None
        if value is not None and token.value != value:
            return None
        self.index += 1
        return token

    def expect(self, kind: str, value: Any = None, what: str = "") -> _Token:
        token = self.match(kind, value)
        if token is None:
            expected = what or (value if value is not None else kind)
            raise self.error(f"expected {expected}")
        return token

    def expect_keyword(self, keyword: str) -> _Token:
        return self.expect("KEYWORD", keyword, keyword)

    def at_keyword(self, *keywords: str) -> bool:
        return self.current.kind == "KEYWORD" and self.current.value in keywords

    # -- grammar ----------------------------------------------------------
    def parse(self) -> Pattern:
        if self.current.kind == "EOF":
            raise self.error("empty pattern")
        observation = self.parse_observation_expressions()
        if self.current.kind != "EOF":
            raise self.error(f"unexpected input {self.current.value!r}")
        return self._build_public_pattern(observation)

    def parse_observation_expressions(self):
        node = self.parse_observation_expression_or()
        while self.at_keyword("FOLLOWEDBY"):
            self.advance()
            right = self.parse_observation_expression_or()
            node = ("FOLLOWEDBY", node, right)
            self.observation_operators.append("FOLLOWEDBY")
        return node

    def parse_observation_expression_or(self):
        node = self.parse_observation_expression_and()
        while self.at_keyword("OR"):
            self.advance()
            right = self.parse_observation_expression_and()
            node = ("OR", node, right)
            self.observation_operators.append("OR")
        return node

    def parse_observation_expression_and(self):
        node = self.parse_observation_expression()
        while self.at_keyword("AND"):
            self.advance()
            right = self.parse_observation_expression()
            node = ("AND", node, right)
            self.observation_operators.append("AND")
        return node

    def parse_observation_expression(self):
        if self.match("["):
            comparison = self.parse_comparison_expression()
            self.expect("]", "]", "']'")
            node = ("comparison", comparison)
            simple_observation = True
        elif self.match("("):
            node = self.parse_observation_expressions()
            self.expect(")", ")", "')'")
            node = ("group", node)
            simple_observation = False
        else:
            raise self.error("expected '[' or '('")
        # Qualifiers (zero or more, left-to-right; duplicate types are invalid).
        applied_qualifiers: List[str] = []
        while True:
            if self.at_keyword("START"):
                self.advance()
                start = self.expect("TIMESTAMP", what="timestamp literal")
                self.expect_keyword("STOP")
                stop = self.expect("TIMESTAMP", what="timestamp literal")
                self._add_qualifier(
                    f"START {start.value} STOP {stop.value}",
                    "STARTSTOP",
                    applied_qualifiers,
                    simple_observation,
                )
                continue
            if self.at_keyword("WITHIN"):
                self.advance()
                value = self._expect_positive_number()
                self.expect_keyword("SECONDS")
                self._add_qualifier(
                    f"WITHIN {value} SECONDS", "WITHIN", applied_qualifiers, simple_observation
                )
                continue
            if self.at_keyword("REPEATS"):
                self.advance()
                value = self._expect_positive_int()
                self.expect_keyword("TIMES")
                self._add_qualifier(
                    f"REPEATS {value} TIMES", "REPEATS", applied_qualifiers, simple_observation
                )
                continue
            break
        if applied_qualifiers:
            node = ("qualified", node, tuple(applied_qualifiers))
        return node

    def _expect_positive_number(self):
        token = self.current
        if token.kind != "NUMBER" or token.value <= 0:
            raise self.error("expected a positive number")
        self.advance()
        return token.value

    def _expect_positive_int(self):
        token = self.current
        if token.kind != "NUMBER" or not isinstance(token.value, int) or token.value <= 0:
            raise self.error("expected a positive integer")
        self.advance()
        return token.value

    def _add_qualifier(
        self, text: str, qualifier_type: str, applied: List[str], enforce_unique: bool
    ) -> None:
        # STIX 2.1 validator semantics: a *simple* observation expression
        # (bracketed) must not carry two qualifiers of the same type, while a
        # parenthesized compound expression starts a fresh qualifier scope
        # (e.g. "([a] REPEATS 2 TIMES) REPEATS 2 TIMES" is valid, while
        # "[a] WITHIN 5 SECONDS WITHIN 6 SECONDS" is not).
        if enforce_unique and qualifier_type in applied:
            raise self.error(f"duplicate qualifier type: {qualifier_type}")
        applied.append(qualifier_type)
        self.qualifiers.append(text)

    def parse_comparison_expression(self):
        node = self.parse_comparison_expression_and()
        while self.at_keyword("OR"):
            self.advance()
            right = self.parse_comparison_expression_and()
            node = ("OR", node, right)
        return node

    def parse_comparison_expression_and(self):
        node = self.parse_prop_test()
        while self.at_keyword("AND"):
            self.advance()
            right = self.parse_prop_test()
            node = ("AND", node, right)
        return node

    def _peek_keyword(self, keyword: str) -> bool:
        if self.index + 1 >= len(self.tokens):
            return False
        token = self.tokens[self.index + 1]
        return token.kind == "KEYWORD" and token.value == keyword

    def parse_prop_test(self):
        # Grammar: NOT? EXISTS objectPath
        exists_negated = False
        if self.at_keyword("NOT") and self._peek_keyword("EXISTS"):
            self.advance()
            exists_negated = True
        if self.at_keyword("EXISTS"):
            self.advance()
            path = self.parse_object_path()
            comparison = Comparison(
                object_type=path[0],
                path=self._render_path(path),
                operator="EXISTS",
                negated=exists_negated,
                path_steps=path,
            )
            self.comparisons.append(comparison)
            return ("prop", comparison)
        if self.match("("):
            node = self.parse_comparison_expression()
            self.expect(")", ")", "')'")
            return node

        path = self.parse_object_path()
        negated = False
        if self.at_keyword("NOT"):
            self.advance()
            negated = True
        token = self.current
        if token.kind == "OP" and token.value in _COMPARISON_OPERATORS:
            self.advance()
            literal = self.parse_primitive_literal(orderable=token.value != "=")
            comparison = Comparison(
                object_type=path[0],
                path=self._render_path(path),
                operator=token.value,
                negated=negated,
                value=literal[0],
                path_steps=path,
            )
        elif self.at_keyword("IN"):
            self.advance()
            values = self.parse_set_literal()
            comparison = Comparison(
                object_type=path[0],
                path=self._render_path(path),
                operator="IN",
                negated=negated,
                values=values,
                path_steps=path,
            )
        elif self.at_keyword("LIKE", "MATCHES", "ISSUBSET", "ISSUPERSET"):
            operator = self.advance().value
            literal = self.expect("STRING", what="string literal")
            comparison = Comparison(
                object_type=path[0],
                path=self._render_path(path),
                operator=operator,
                negated=negated,
                value=literal.value,
                path_steps=path,
            )
        else:
            raise self.error("expected a comparison operator")
        self.comparisons.append(comparison)
        return ("prop", comparison)

    def _path_component(self, what: str) -> str:
        token = self.current
        if token.kind == "STRING":
            self.advance()
            return str(token.value)
        if token.kind == "IDENT" and "-" not in token.value:
            self.advance()
            return token.value
        raise self.error(what)

    def parse_object_path(self) -> List[str]:
        # objectType allows hyphenated identifiers; property names do not
        # (quoted property names are always allowed).
        object_type = self.expect("IDENT", what="object type").value
        self.expect(":", ":", "':'")
        path = [object_type, self._path_component("expected a property name")]
        while True:
            if self.match("."):
                path.append(self._path_component("expected a property name after '.'"))
                continue
            if self.match("["):
                token = self.current
                if token.kind == "NUMBER" and isinstance(token.value, int):
                    self.advance()
                    path.append(f"[{token.value}]")
                elif self.match("*"):
                    path.append("[*]")
                else:
                    raise self.error("expected an integer index or '*'")
                self.expect("]", "]", "']'")
                continue
            break
        return path

    @staticmethod
    def _render_path(path: Sequence[str]) -> str:
        rendered = f"{path[0]}:{path[1]}"
        for step in path[2:]:
            rendered += step if step.startswith("[") else f".{step}"
        return rendered

    def parse_set_literal(self) -> List[Any]:
        # Grammar: LPAREN RPAREN | LPAREN primitiveLiteral (COMMA primitiveLiteral)* RPAREN
        self.expect("(", "(", "'('")
        if self.match(")"):
            return []
        values: List[Any] = [self.parse_primitive_literal(orderable=False)[0]]
        while self.match(","):
            values.append(self.parse_primitive_literal(orderable=False)[0])
        self.expect(")", ")", "')'")
        return values

    def parse_primitive_literal(self, orderable: bool = False) -> Tuple[Any, str]:
        token = self.current
        if token.kind == "STRING":
            self.advance()
            return token.value, "string"
        if token.kind == "NUMBER":
            self.advance()
            return token.value, "number"
        if token.kind == "BOOL":
            if orderable:
                raise self.error("boolean literals are not orderable")
            self.advance()
            return token.value, "boolean"
        if token.kind in ("TIMESTAMP", "HEX", "BINARY"):
            self.advance()
            kind = {"TIMESTAMP": "timestamp", "HEX": "hex", "BINARY": "binary"}[token.kind]
            return token.value, kind
        raise self.error("expected a literal value")

    # -- public view ------------------------------------------------------
    def _build_public_pattern(self, root) -> Pattern:
        operators = set(_operators_in(root))
        if self.qualifiers or operators & {"AND", "FOLLOWEDBY"}:
            kind = "compound"
        elif "OR" in operators:
            kind = "or"
        else:
            kind = "simple"
        return Pattern(
            text=self.text,
            kind=kind,
            comparisons=list(self.comparisons),
            qualifiers=list(self.qualifiers),
            observation_operators=list(self.observation_operators),
        )


def _operators_in(node) -> List[str]:
    operators: List[str] = []
    kind = node[0]
    if kind in ("AND", "OR", "FOLLOWEDBY"):
        operators.append(kind)
        operators.extend(_operators_in(node[1]))
        operators.extend(_operators_in(node[2]))
    elif kind in ("group", "comparison", "qualified"):
        operators.extend(_operators_in(node[1]))
    return operators


def parse_pattern_ast(pattern: str) -> Pattern:
    """Parse and validate a STIX 2.1 pattern expression.

    Raises :class:`PatternSyntaxError` when the pattern violates the grammar
    (including duplicate qualifiers).  A syntactically valid but
    matcher-unsupported pattern is returned normally; use
    :func:`classify_pattern` to learn whether it can be matched.
    """
    if not isinstance(pattern, str) or not pattern.strip():
        raise PatternSyntaxError("pattern must be a non-empty string", 0, str(pattern or ""))
    tokens = _tokenize(pattern)
    return _Parser(tokens, pattern).parse()


# ---------------------------------------------------------------------------
# Matching projection: pattern -> flat observables
# ---------------------------------------------------------------------------
_IP_PATHS = {"ipv4-addr:value": "ipv4-addr", "ipv6-addr:value": "ipv6-addr"}
_SIMPLE_PATHS = {
    "domain-name:value": "domain-name",
    "url:value": "url",
    "email-addr:value": "email-addr",
}
_HASH_OBJECT_TYPES = ("file", "x509-certificate")
_HASH_ALGORITHMS = {
    "md5": "md5",
    "sha1": "sha1",
    "sha-1": "sha1",
    "sha256": "sha256",
    "sha-256": "sha256",
    "sha512": "sha512",
    "sha-512": "sha512",
}
_HEX_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}

_MATCHABLE_OPERATORS = {"=", "ISSUBSET", "IN"}


def _hash_algorithm_from_path(path_steps: Sequence[str]) -> Optional[str]:
    """Return the hash algorithm for a ``file:hashes...`` object path, if any."""
    if len(path_steps) < 2:
        return None
    if path_steps[1] != "hashes":
        return None
    if len(path_steps) == 2:
        return None  # bare file:hashes cannot be matched without an algorithm
    if len(path_steps) != 3:
        return None
    algorithm = str(path_steps[2]).strip("'\"").lower()
    return _HASH_ALGORITHMS.get(algorithm)


def _comparison_observables(comparison: Comparison) -> Tuple[Optional[List[Tuple[str, str]]], str]:
    """Project one comparison to observables or return (None, reason)."""
    if comparison.operator not in _MATCHABLE_OPERATORS:
        return None, f"operator {comparison.operator} is not matchable as a flat IOC"
    if comparison.negated:
        return None, "negated comparison is not matchable as a flat IOC"
    path = comparison.path_steps
    if not path or len(path) < 2:
        return None, "invalid object path"

    full_path = comparison.path
    if full_path in _IP_PATHS:
        obs_type = _IP_PATHS[full_path]
        values = comparison.values if comparison.operator == "IN" else [comparison.value]
        if not values:
            return None, "empty IN set"
        observables: List[Tuple[str, str]] = []
        for value in values:
            if not isinstance(value, str):
                return None, "IP comparison value must be a string"
            try:
                observables.append((obs_type, normalize_value(obs_type, value)))
            except ValueError as exc:
                return None, f"invalid IP value {value!r}: {exc}"
        return observables, ""

    if full_path in _SIMPLE_PATHS:
        obs_type = _SIMPLE_PATHS[full_path]
        values = comparison.values if comparison.operator == "IN" else [comparison.value]
        if comparison.operator == "IN" and not values:
            return None, "empty IN set"
        observables = []
        for value in values:
            if not isinstance(value, str):
                return None, "observable comparison value must be a string"
            try:
                observables.append((obs_type, normalize_value(obs_type, value)))
            except ValueError as exc:
                return None, f"invalid {obs_type} value {value!r}: {exc}"
        return observables, ""

    if path[0] in _HASH_OBJECT_TYPES:
        algorithm = _hash_algorithm_from_path(path)
        if algorithm is None:
            return None, "hash path does not specify a supported algorithm"
        values = comparison.values if comparison.operator == "IN" else [comparison.value]
        if comparison.operator == "ISSUBSET":
            return None, "ISSUBSET is only supported for IP observable paths"
        observables = []
        for value in values:
            if not isinstance(value, str):
                return None, "hash value must be a string"
            try:
                digest = normalize_value("file", value)
            except ValueError as exc:
                return None, f"invalid hash value {value!r}: {exc}"
            implied = _HEX_LENGTHS.get(len(digest))
            if implied is not None and implied != algorithm:
                return None, f"hash length does not match algorithm {algorithm}"
            observables.append(("file", digest))
        return observables, ""

    return None, f"object path {full_path!r} is not supported by the flat IOC matcher"


def _collect_observables(node) -> Tuple[List[Tuple[str, str]], List[str]]:
    """Walk an internal AST node collecting matchable observables.

    Returns ``(observables, reasons)``.  Only OR composition is flattened:
    a pattern containing AND/FOLLOWEDBY/qualifiers/negation/range operators is
    rejected (it cannot be projected to flat IOC matching without false
    positives; see docs/STIX-COMPLIANCE.md).
    """
    kind = node[0]
    if kind == "prop":
        observables, reason = _comparison_observables(node[1])
        return (observables or [], [] if reason == "" else [reason])
    if kind == "comparison":
        return _collect_observables(node[1])
    if kind == "group":
        return _collect_observables(node[1])
    if kind == "OR":
        left_obs, left_reasons = _collect_observables(node[1])
        right_obs, right_reasons = _collect_observables(node[2])
        return left_obs + right_obs, left_reasons + right_reasons
    if kind in ("AND", "FOLLOWEDBY"):
        return [], [
            f"{kind} expressions cannot be projected to flat observable matching"
        ]
    if kind == "qualified":
        return [], [
            "qualifiers (" + ", ".join(node[2]) + ") cannot be projected to flat observable matching"
        ]
    return [], ["unsupported pattern structure"]


def classify_pattern(pattern: str) -> PatternClassification:
    """Validate a STIX 2.1 pattern and project it onto matchable observables.

    Raises :class:`PatternSyntaxError` for grammar violations.  For a valid
    pattern returns a :class:`PatternClassification`; ``matchable`` is False
    with a human-readable ``reason`` for compound/negated/range/unsupported
    patterns.
    """
    if not isinstance(pattern, str) or not pattern.strip():
        raise PatternSyntaxError("pattern must be a non-empty string", 0, str(pattern or ""))
    parser = _Parser(_tokenize(pattern), pattern)
    root = parser.parse_observation_expressions()
    if parser.current.kind != "EOF":
        raise parser.error(f"unexpected input {parser.current.value!r}")
    observables, reasons = _collect_observables(root)
    if observables and not reasons:
        return PatternClassification(True, "", _dedupe(observables), parser._build_public_pattern(root))
    if observables and reasons:
        # Mixed patterns (e.g. an OR between a supported equality and a LIKE):
        # refuse to partially project so the caller cannot mistake it for full
        # coverage.  Conservative by design.
        return PatternClassification(
            False,
            "pattern mixes matchable and unmatchable comparisons: " + "; ".join(reasons),
            [],
            parser._build_public_pattern(root),
        )
    return PatternClassification(
        False, "; ".join(reasons) or "pattern is not matchable", [], parser._build_public_pattern(root)
    )


# ---------------------------------------------------------------------------
# Value normalisation (shared by the store, CDB writer and matcher)
# ---------------------------------------------------------------------------
_OBSERVABLE_TYPE_ORDER = {
    "ipv4-addr": 0,
    "ipv6-addr": 1,
    "domain-name": 2,
    "url": 3,
    "file": 4,
    "email-addr": 5,
}


def _dedupe(observables: Iterable[Tuple[str, str]]) -> List[Tuple[str, str]]:
    """De-duplicate and deterministically order observable ``(type, value)`` pairs."""
    seen = set()
    result: List[Tuple[str, str]] = []
    for observable in observables:
        if observable in seen:
            continue
        seen.add(observable)
        result.append(observable)
    result.sort(key=lambda item: (_OBSERVABLE_TYPE_ORDER.get(item[0], 99), item[1]))
    return result


def _normalize_ip(value: str, version: int) -> str:
    text = value.strip()
    try:
        if "/" in text:
            network = ipaddress.ip_network(text, strict=False)
            if network.version != version:
                raise ValueError("IP version mismatch")
            return str(network)
        address = ipaddress.ip_address(text)
        if address.version != version:
            raise ValueError("IP version mismatch")
        return str(address)
    except ValueError as exc:
        raise ValueError(f"invalid IPv{version} value: {text}") from exc


def _normalize_domain(value: str) -> str:
    domain = value.strip().rstrip(".").lower()
    if not domain or len(domain) > 253:
        raise ValueError("invalid domain name")
    if any(char.isspace() for char in domain) or "/" in domain or ":" in domain:
        raise ValueError("invalid domain name")
    return domain


def _normalize_url(value: str) -> str:
    url = value.strip()
    if not url:
        raise ValueError("empty URL")
    parsed = urllib.parse.urlsplit(url)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError("URL is not absolute")
    return urllib.parse.urlunsplit(
        (parsed.scheme.lower(), parsed.netloc.lower(), parsed.path or "", parsed.query, parsed.fragment)
    )


def _normalize_hash(value: str) -> str:
    digest = value.strip().lower()
    if not re.fullmatch(r"[0-9a-f]+", digest):
        raise ValueError("hash is not hexadecimal")
    if len(digest) not in _HEX_LENGTHS:
        raise ValueError(f"unsupported hash length {len(digest)}")
    return digest


def normalize_value(obs_type: str, value: str) -> str:
    """Normalise an observable value for a given internal observable type.

    Raises :class:`ValueError` for unsupported types or invalid values; callers
    treat that as "skip this indicator" rather than crashing the sync.
    """
    if obs_type not in _OBSERVABLE_TYPE_ORDER:
        raise ValueError(f"unsupported observable type: {obs_type}")
    if obs_type == "ipv4-addr":
        return _normalize_ip(value, 4)
    if obs_type == "ipv6-addr":
        return _normalize_ip(value, 6)
    if obs_type == "domain-name":
        return _normalize_domain(value)
    if obs_type == "url":
        return _normalize_url(value)
    if obs_type == "file":
        return _normalize_hash(value)
    if obs_type == "email-addr":
        email = value.strip().lower()
        if "@" not in email or any(char.isspace() for char in email):
            raise ValueError("invalid email address")
        return email
    raise ValueError(f"unsupported observable type: {obs_type}")


# ---------------------------------------------------------------------------
# Indicator parsing
# ---------------------------------------------------------------------------
_SECONDS_NOW = None  # kept for API compatibility / monkeypatching in tests


def _parse_iso_datetime(value: Any) -> Optional[str]:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


parse_iso_datetime = _parse_iso_datetime


@dataclass
class ParsedIndicator:
    """A STIX 2.1 indicator with the matcher-usable observables extracted."""

    stix_id: str
    pattern: str
    observables: List[Tuple[str, str]] = field(default_factory=list)
    confidence: int = 0
    labels: List[str] = field(default_factory=list)
    indicator_types: List[str] = field(default_factory=list)
    name: str = ""
    description: str = ""
    valid_from: Optional[str] = None
    valid_until: Optional[str] = None
    revoked: bool = False
    created: Optional[str] = None
    modified: Optional[str] = None
    spec_version: str = "2.1"
    pattern_type: str = "stix"
    pattern_version: str = "2.1"
    object_marking_refs: List[str] = field(default_factory=list)
    external_references: List[Dict[str, Any]] = field(default_factory=list)
    kill_chain_phases: List[Dict[str, Any]] = field(default_factory=list)

    def to_row(self) -> Dict[str, Any]:
        """Return a JSON-serialisable representation (used for logging/tests)."""
        return {
            "stix_id": self.stix_id,
            "pattern": self.pattern,
            "observables": [list(item) for item in self.observables],
            "confidence": self.confidence,
            "labels": list(self.labels),
            "indicator_types": list(self.indicator_types),
            "name": self.name,
            "description": self.description,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "revoked": self.revoked,
            "created": self.created,
            "modified": self.modified,
            "spec_version": self.spec_version,
            "pattern_type": self.pattern_type,
            "pattern_version": self.pattern_version,
            "object_marking_refs": list(self.object_marking_refs),
            "external_references": list(self.external_references),
            "kill_chain_phases": list(self.kill_chain_phases),
        }


def _as_string_list(value: Any) -> List[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value]


def _as_dict_list(value: Any) -> List[Dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def parse_indicator(
    stix_object: Dict[str, Any], strict: bool = True
) -> Optional[ParsedIndicator]:
    """Parse a STIX 2.1 ``indicator`` object.

    Returns ``None`` (never raises) for non-indicator objects, spec-invalid
    indicators, patterns that violate the STIX Patterning grammar, and
    indicators whose pattern cannot be projected to matchable observables.
    Use :func:`parse_indicator_ex` when the rejection reason matters (the sync
    CLI reports it in its statistics).
    """
    parsed, _reason = parse_indicator_ex(stix_object, strict=strict)
    return parsed


def parse_indicator_ex(
    stix_object: Dict[str, Any], strict: bool = True
) -> Tuple[Optional[ParsedIndicator], str]:
    """Like :func:`parse_indicator` but also returns a rejection reason."""
    if not isinstance(stix_object, dict):
        return None, "not a JSON object"
    if stix_object.get("type") != "indicator":
        return None, "not an indicator object"
    stix_id = stix_object.get("id")
    if not isinstance(stix_id, str) or not stix_id.startswith("indicator--"):
        return None, "invalid or missing indicator id"
    spec_version = str(stix_object.get("spec_version") or "2.1")
    if spec_version not in ("2.0", "2.1"):
        return None, f"unsupported STIX spec_version {spec_version!r}"
    pattern = stix_object.get("pattern")
    if not isinstance(pattern, str) or not pattern.strip():
        return None, "missing pattern"
    pattern_type = str(stix_object.get("pattern_type") or "stix")
    if pattern_type != "stix":
        return None, f"unsupported pattern_type {pattern_type!r}"
    pattern_version = str(stix_object.get("pattern_version") or spec_version)

    if strict:
        missing = [
            key
            for key in ("created", "modified", "valid_from")
            if not isinstance(stix_object.get(key), str) or not stix_object.get(key)
        ]
        if missing:
            return None, f"missing required STIX 2.1 indicator properties: {', '.join(missing)}"

    try:
        classification = classify_pattern(pattern)
    except PatternSyntaxError as exc:
        return None, f"invalid STIX pattern: {exc}"

    valid_from = _parse_iso_datetime(stix_object.get("valid_from"))
    valid_until = _parse_iso_datetime(stix_object.get("valid_until"))
    if strict and valid_from is None:
        return None, "invalid valid_from timestamp"
    if valid_until is not None and valid_from is not None and valid_until <= valid_from:
        return None, "valid_until must be greater than valid_from"
    if not classification.matchable:
        return None, f"pattern not matchable: {classification.reason}"

    confidence = stix_object.get("confidence")
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
        confidence = 0
    confidence = max(0, min(100, int(confidence)))

    return (
        ParsedIndicator(
            stix_id=stix_id,
            pattern=pattern,
            observables=classification.observables,
            confidence=confidence,
            labels=_as_string_list(stix_object.get("labels")),
            indicator_types=_as_string_list(stix_object.get("indicator_types")),
            name=str(stix_object.get("name") or ""),
            description=str(stix_object.get("description") or ""),
            valid_from=valid_from,
            valid_until=valid_until,
            revoked=bool(stix_object.get("revoked", False)),
            created=_parse_iso_datetime(stix_object.get("created")),
            modified=_parse_iso_datetime(stix_object.get("modified")),
            spec_version=spec_version,
            pattern_type=pattern_type,
            pattern_version=pattern_version,
            object_marking_refs=_as_string_list(stix_object.get("object_marking_refs")),
            external_references=_as_dict_list(stix_object.get("external_references")),
            kill_chain_phases=_as_dict_list(stix_object.get("kill_chain_phases")),
        ),
        "",
    )


def parse_pattern(pattern: str) -> List[Tuple[str, str]]:
    """Return the flat matchable observables of a STIX pattern.

    Returns ``[]`` for invalid patterns as well as for valid-but-unmatchable
    patterns (the strict/conformance entry points are
    :func:`parse_pattern_ast` and :func:`classify_pattern`).
    """
    try:
        classification = classify_pattern(pattern)
    except PatternSyntaxError:
        return []
    return list(classification.observables) if classification.matchable else []


def iter_indicators(objects: Iterable[Dict[str, Any]]) -> Iterable[ParsedIndicator]:
    """Yield parsed indicators from an iterable of STIX objects."""
    for stix_object in objects:
        parsed = parse_indicator(stix_object)
        if parsed is not None:
            yield parsed


def indicator_type_for_observable(obs_type: str) -> str:
    """Human-readable type label for logs/dashboards."""
    return {
        "ipv4-addr": "ipv4",
        "ipv6-addr": "ipv6",
        "domain-name": "domain",
        "url": "url",
        "file": "hash",
        "email-addr": "email",
    }.get(obs_type, obs_type)
