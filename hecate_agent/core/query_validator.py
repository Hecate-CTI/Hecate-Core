"""Automated query syntax validation and linter engine for transpiled EDR and SIEM queries.

Validates transpiled search queries across major dialects (KQL, CQL, LEQL, S1QL, SPL, EQL)
for syntactic soundness, balanced quotes/delimiters, valid regex compilation, and vendor-specific
query grammar before disk persistence or pull request publishing.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import ClassVar, Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)


@dataclass
class ValidationIssue:
    """A specific defect or warning identified during query linting."""

    severity: str  # "error" or "warning"
    code: str
    message: str
    line_number: Optional[int] = None

    def __str__(self) -> str:
        loc = f" (line {self.line_number})" if self.line_number else ""
        return f"[{self.severity.upper()}] {self.code}: {self.message}{loc}"


@dataclass
class QueryValidationResult:
    """Complete validation report for a transpiled search query."""

    target: str
    dialect: str
    query: str
    is_valid: bool
    sanity_score: float
    issues: List[ValidationIssue] = field(default_factory=list)
    #: The parser that accepted or refused the query. Empty means that no parser
    #: checked it: ``is_valid`` then says only that no simple check failed.
    parser: str = ""

    @property
    def verification(self) -> str:
        """``parsed``, ``failed`` or ``unverified``. Only a real parser verifies a query."""
        if not self.is_valid:
            return "failed"
        return "parsed" if self.parser else "unverified"

    @property
    def has_warnings(self) -> bool:
        return any(i.severity == "warning" for i in self.issues)

    @property
    def error_messages(self) -> List[str]:
        return [i.message for i in self.issues if i.severity == "error"]

    def summary(self) -> str:
        if self.is_valid:
            warn_txt = f" with {len(self.issues)} warning(s)" if self.issues else ""
            label = f"PARSED by {self.parser}" if self.parser else "UNVERIFIED, no simple check failed"
            return f"{label} (score: {self.sanity_score:.2f}{warn_txt})"
        errs = "; ".join(self.error_messages)
        return f"INVALID (score: {self.sanity_score:.2f}): {errs}"


_LITERALS_RE = re.compile(r'@"[^"]*"|@\'[^\']*\'|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
_REGEX_LITERAL_RE = re.compile(r"/(?:\\.|[^/\\\n])+/i?")
_DANGLING_RE = re.compile(
    r"\b(?:and|or|not)\s+(?:and|or)\b|(?:\(|\bwhere)\s*(?:and|or)\b|\b(?:and|or|not)\s*(?:\)|\||$)", re.IGNORECASE
)
_KQL_SOURCE_RE = re.compile(r"(?:let|union|search|find|print|datatable|externaldata)\b|\w+(?:\s*\(.*\))?\s*(?:\||;|$)|\(")


def _dangling_operator(query: str) -> List[ValidationIssue]:
    """An AND, OR or NOT with nothing to join, outside quoted text."""
    match = _DANGLING_RE.search(_REGEX_LITERAL_RE.sub('""', _LITERALS_RE.sub('""', query)).strip())
    if not match:
        return []
    return [ValidationIssue("error", "DANGLING_OPERATOR", f"Operator without an operand near '{' '.join(match.group().split())}'")]


def _parse_eql(query: str) -> Tuple[str, Optional[str]]:
    """``(parser, error)`` from the optional eql package; an empty parser means unverified.

    eql 1.0.1 refuses ``with runs=`` even where Elastic accepts it, so its answer
    about such a query is not used either way.
    """
    if re.search(r"\bwith\s+runs\s*=", _LITERALS_RE.sub('""', query), re.IGNORECASE):
        return "", None
    try:
        import eql  # type: ignore[import-not-found, import-untyped, unused-ignore]
        from eql.parser import elasticsearch_syntax  # type: ignore[import-not-found, import-untyped, unused-ignore]
    except ImportError:
        return "", None
    name = f"eql {eql.__version__}"
    try:
        with elasticsearch_syntax:
            eql.parse_query(query)
    except eql.EqlError as exc:
        return name, " ".join(str(exc).split())[:240]
    return name, None


def _split_unquoted_pipe(query: str) -> List[str]:
    """Split query on '|' characters that are not within single or double quotes."""
    stages: List[str] = []
    current: List[str] = []
    in_quote: Optional[str] = None
    escaped = False

    for char in query:
        if escaped:
            current.append(char)
            escaped = False
            continue

        if char == "\\":
            current.append(char)
            escaped = True
            continue

        if in_quote:
            current.append(char)
            if char == in_quote:
                in_quote = None
        elif char in ('"', "'"):
            in_quote = char
            current.append(char)
        elif char == "|":
            stages.append("".join(current).strip())
            current = []
        else:
            current.append(char)

    stages.append("".join(current).strip())
    return stages


def _scan_query_segments(query: str) -> List[Tuple[str, str, int]]:
    """Split a query into ('code' | 'string' | 'regex', text, start_offset) segments."""
    segments: List[Tuple[str, str, int]] = []
    n = len(query)
    idx = 0
    code_start = 0

    def _flush_code(end: int) -> None:
        if end > code_start:
            segments.append(("code", query[code_start:end], code_start))

    while idx < n:
        ch = query[idx]
        if ch in ('"', "'"):
            _flush_code(idx)
            quote = ch
            start = idx
            idx += 1
            while idx < n:
                cur = query[idx]
                if cur == "\\":
                    idx += 2
                    continue
                if cur == quote:
                    idx += 1
                    break
                idx += 1
            segments.append(("string", query[start:idx], start))
            code_start = idx
            continue
        if ch == "/" and idx > 0 and query[idx - 1] in ("=", "~") and not (idx + 1 < n and query[idx + 1] == "/"):
            look = idx + 1
            look_esc = False
            closed = False
            while look < n:
                lch = query[look]
                if look_esc:
                    look_esc = False
                elif lch == "\\":
                    look_esc = True
                elif lch == "/":
                    closed = True
                    break
                look += 1
            if closed:
                _flush_code(idx)
                segments.append(("regex", query[idx : look + 1], idx))
                idx = look + 1
                code_start = idx
                continue
        idx += 1

    _flush_code(n)
    return segments


def _unescape_double_quoted(raw: str) -> str:
    """Decode standard string literal escapes while keeping regex escapes intact."""
    out: List[str] = []
    i = 0
    n = len(raw)
    escapes = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", '"': '"', "\\": "\\"}
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                i += 2
                continue
            if nxt == "u" and i + 6 <= n:
                hex_part = raw[i + 2 : i + 6]
                try:
                    out.append(chr(int(hex_part, 16)))
                    i += 6
                    continue
                except ValueError:
                    pass
            out.append(ch + nxt)
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


class QueryValidator:
    """Dialect-aware query syntax and grammar validator."""

    DIALECT_MAPPING: ClassVar[Dict[str, str]] = {
        "sentinel_kql": "kql",
        "crowdstrike_cql": "cql",
        "rapid7_leql": "leql",
        "sentinelone_s1ql": "s1ql",
        "splunk_spl": "spl",
        "elastic_eql": "eql",
    }

    # Standard KQL pipe commands
    KQL_VALID_COMMANDS: ClassVar[Set[str]] = {
        "where",
        "summarize",
        "project",
        "project-away",
        "project-rename",
        "project-reorder",
        "extend",
        "distinct",
        "take",
        "limit",
        "sort",
        "order",
        "join",
        "lookup",
        "count",
        "mv-expand",
        "top",
        "sample",
        "render",
        "parse",
        "make-series",
    }

    # Splunk valid pipe commands
    SPL_VALID_COMMANDS: ClassVar[Set[str]] = {
        "search",
        "where",
        "table",
        "fields",
        "stats",
        "eval",
        "dedup",
        "rename",
        "sort",
        "rex",
        "lookup",
        "head",
        "tail",
        "top",
        "rare",
        "transaction",
        "timechart",
        "chart",
    }

    # EQL valid event categories
    EQL_EVENT_CATEGORIES: ClassVar[Set[str]] = {
        "any",
        "process",
        "network",
        "web",
        "file",
        "registry",
        "dns",
        "user",
        "group",
        "host",
        "authentication",
        "configuration",
        "driver",
        "iam",
        "package",
        "threat",
        "sequence",
    }

    def validate(self, target: str, query: str) -> QueryValidationResult:
        """Validate a transpiled query string against universal and dialect-specific rules.

        Args:
            target: The target platform identifier (e.g. sentinel_kql, splunk_spl).
            query: The raw query string to validate.

        Returns:
            QueryValidationResult indicating validity, sanity score, and any issues found.
        """
        dialect = self.DIALECT_MAPPING.get(target, target)
        issues: List[ValidationIssue] = []

        # 1. Universal hygiene & delimiter checks
        issues.extend(self._validate_general_hygiene(query))
        issues.extend(self._validate_delimiters(query))
        issues.extend(self._validate_embedded_regexes(query))

        # 2. Dialect-specific validation
        if dialect == "kql":
            issues.extend(self._validate_kql(query))
        elif dialect == "cql":
            issues.extend(self._validate_cql(query))
        elif dialect == "leql":
            issues.extend(self._validate_leql(query))
        elif dialect == "s1ql":
            issues.extend(self._validate_s1ql(query))
        elif dialect == "spl":
            issues.extend(self._validate_spl(query))
        elif dialect == "eql":
            issues.extend(self._validate_eql(query))
        if dialect in {"kql", "leql", "s1ql", "eql"}:
            issues.extend(_dangling_operator(query))

        # 3. A real parser, where there is one
        parser = ""
        if dialect == "eql" and not any(i.severity == "error" for i in issues):
            parser, problem = _parse_eql(query)
            if problem:
                issues.append(ValidationIssue("error", "EQL_PARSE_ERROR", f"{parser} cannot parse the query: {problem}"))

        # Calculate score and validity
        error_count = sum(1 for i in issues if i.severity == "error")
        warning_count = sum(1 for i in issues if i.severity == "warning")

        score = max(0.0, 1.0 - (error_count * 0.4) - (warning_count * 0.1))
        is_valid = error_count == 0

        return QueryValidationResult(
            target=target,
            dialect=dialect,
            query=query,
            is_valid=is_valid,
            sanity_score=round(score, 2),
            issues=issues,
            parser=parser,
        )

    def _validate_general_hygiene(self, query: str) -> List[ValidationIssue]:
        issues: List[ValidationIssue] = []
        stripped = query.strip()
        if not stripped:
            issues.append(
                ValidationIssue(
                    severity="error",
                    code="EMPTY_QUERY",
                    message="Query is empty or contains only whitespace",
                )
            )
            return issues

        # Check for unexpanded template markers or placeholder text.
        # Skip TODO/FIXME inside quoted strings and regex literals so legitimate values pass.
        placeholder_token = re.compile(r"<[A-Z0-9_]{3,}>")
        todo_pattern = re.compile(r"\b(?:TODO|FIXME)\b")
        match = placeholder_token.search(query)
        if match:
            issues.append(
                ValidationIssue(
                    severity="error",
                    code="UNEXPANDED_PLACEHOLDER",
                    message=f"Query contains unexpanded placeholder '{match.group(0)}'",
                )
            )
        else:
            for kind, text, _ in _scan_query_segments(query):
                if kind == "code":
                    todo_match = todo_pattern.search(text)
                    if todo_match:
                        issues.append(
                            ValidationIssue(
                                severity="error",
                                code="UNEXPANDED_PLACEHOLDER",
                                message=f"Query contains unexpanded placeholder '{todo_match.group(0)}'",
                            )
                        )
                        break

        # Check for null bytes or illegal control characters (including raw newlines/tabs inside literals)
        for kind, text, _ in _scan_query_segments(query):
            if kind in ("string", "regex"):
                if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
                    issues.append(
                        ValidationIssue(
                            severity="error",
                            code="ILLEGAL_CONTROL_CHARACTER",
                            message=f"Query contains raw control character or newline inside {kind} literal",
                        )
                    )
                    break
            elif any(ch == "\r" or (ord(ch) < 0x20 and ch not in ("\n", "\t")) or ord(ch) == 0x7F for ch in text):
                issues.append(
                    ValidationIssue(
                        severity="error",
                        code="ILLEGAL_CONTROL_CHARACTER",
                        message="Query contains illegal control character",
                    )
                )
                break

        return issues

    def _validate_delimiters(self, query: str) -> List[ValidationIssue]:
        """Validate delimiter and quote pairing taking string escapes into account."""
        issues: List[ValidationIssue] = []
        stack: List[Tuple[str, int]] = []
        pairs = {")": "(", "]": "[", "}": "{"}

        in_single_quote = False
        in_double_quote = False
        in_regex = False
        escape = False

        idx = 0
        n = len(query)
        while idx < n:
            ch = query[idx]
            if escape:
                escape = False
                idx += 1
                continue
            if ch == "\\":
                escape = True
                idx += 1
                continue
            if in_regex:
                if ch == "/":
                    in_regex = False
                idx += 1
                continue
            if ch == "'" and not in_double_quote:
                in_single_quote = not in_single_quote
                idx += 1
                continue
            if ch == '"' and not in_single_quote:
                in_double_quote = not in_double_quote
                idx += 1
                continue

            if in_single_quote or in_double_quote:
                idx += 1
                continue

            # CQL and LEQL embed regex predicates as `=/pattern/flags` or `~/pattern/flags`.
            # Skip delimiters/quotes inside closed `/.../` literals so literal `"` or `(`
            # inside a regex pattern does not trigger false quote/delimiter mismatches.
            if ch == "/" and idx > 0 and query[idx - 1] in ("=", "~"):
                look = idx + 1
                look_esc = False
                closed = False
                while look < n and query[look] != "\n":
                    lch = query[look]
                    if look_esc:
                        look_esc = False
                    elif lch == "\\":
                        look_esc = True
                    elif lch == "/":
                        closed = True
                        break
                    look += 1
                if closed:
                    in_regex = True
                    idx += 1
                    continue

            if ch in "([{":
                stack.append((ch, idx))
            elif ch in ")]}":
                if not stack:
                    issues.append(
                        ValidationIssue(
                            severity="error",
                            code="UNOPENED_DELIMITER",
                            message=f"Closing delimiter '{ch}' without matching open at position {idx}",
                        )
                    )
                else:
                    top, top_idx = stack.pop()
                    if top != pairs[ch]:
                        issues.append(
                            ValidationIssue(
                                severity="error",
                                code="MISMATCHED_DELIMITER",
                                message=f"Mismatched delimiter '{top}' at {top_idx} closed by '{ch}' at {idx}",
                            )
                        )
            idx += 1

        if in_single_quote:
            issues.append(
                ValidationIssue(
                    severity="error",
                    code="UNTERMINATED_SINGLE_QUOTE",
                    message="Unterminated single quote in query",
                )
            )
        if in_double_quote:
            issues.append(
                ValidationIssue(
                    severity="error",
                    code="UNTERMINATED_DOUBLE_QUOTE",
                    message="Unterminated double quote in query",
                )
            )
        for top, idx in stack:
            issues.append(
                ValidationIssue(
                    severity="error",
                    code="UNCLOSED_DELIMITER",
                    message=f"Unclosed delimiter '{top}' opened at position {idx}",
                )
            )

        return issues

    def _validate_embedded_regexes(self, query: str) -> List[ValidationIssue]:
        """Validate embedded regular expressions across all supported dialects."""
        issues: List[ValidationIssue] = []

        def _check(pattern: str, flags: int = 0) -> None:
            try:
                re.compile(pattern, flags)
            except re.error as exc:
                issues.append(
                    ValidationIssue(
                        severity="error",
                        code="INVALID_REGEX_SYNTAX",
                        message=f"Invalid regular expression '/{pattern}/': {exc}",
                    )
                )

        segments = _scan_query_segments(query)
        for idx, (kind, text, start) in enumerate(segments):
            if kind == "regex":
                raw_pattern = text[1:-1]
                tail = query[start + len(text) :]
                flags_match = re.match(r"([a-z]*)", tail)
                flags_str = flags_match.group(1) if flags_match else ""
                flags = 0
                if "i" in flags_str:
                    flags |= re.IGNORECASE
                if "m" in flags_str:
                    flags |= re.MULTILINE
                if "s" in flags_str:
                    flags |= re.DOTALL
                _check(raw_pattern, flags)
            elif kind == "code" and idx + 1 < len(segments) and segments[idx + 1][0] == "string":
                next_lit = segments[idx + 1][1]
                if len(next_lit) < 2 or next_lit[0] != next_lit[-1]:
                    continue
                is_direct_regex = bool(
                    re.search(
                        r"(?:\bregex~?\s*|\bmatches\s+regex\s*@?|\bRegExp\s*|\|\s*regex\s+(?:[\w.:-]+\s*(?:=|!=)\s*)?|\bmatch\s*\([^,()]+,\s*)$",
                        text,
                    )
                )
                is_quoted_field_match = (
                    not is_direct_regex
                    and bool(re.fullmatch(r"\s*,\s*", text))
                    and idx >= 2
                    and segments[idx - 1][0] == "string"
                    and segments[idx - 2][0] == "code"
                    and bool(re.search(r"\bmatch\s*\(\s*$", segments[idx - 2][1]))
                )
                if not (is_direct_regex or is_quoted_field_match):
                    continue
                inner = next_lit[1:-1]
                if is_direct_regex and text.endswith("@"):
                    decoded = inner.replace('""', '"')
                elif next_lit[0] == '"':
                    decoded = _unescape_double_quoted(inner)
                else:
                    decoded = inner
                _check(decoded)
        return issues

    def _validate_kql(self, query: str) -> List[ValidationIssue]:
        """Validate Microsoft Sentinel / Defender KQL syntax."""
        issues: List[ValidationIssue] = []
        lines = [line.strip() for line in query.strip().split("\n") if line.strip()]
        if not lines:
            return issues

        source = next((line for line in lines if not line.startswith("//")), "")
        if not _KQL_SOURCE_RE.match(source):
            issues.append(ValidationIssue("error", "KQL_NO_TABLE", f"KQL query does not start with a table: '{source[:60]}'"))

        # Check pipe operators
        for line in lines:
            if line.startswith("|"):
                body = line[1:].strip()
                if not body:
                    issues.append(
                        ValidationIssue(
                            severity="error",
                            code="EMPTY_PIPE_OPERATION",
                            message="Empty pipe '|' with no command keyword",
                        )
                    )
                    continue
                cmd = body.split()[0].lower()
                if cmd not in self.KQL_VALID_COMMANDS:
                    issues.append(
                        ValidationIssue(
                            severity="warning",
                            code="UNKNOWN_KQL_OPERATOR",
                            message=f"Unrecognized KQL pipe operator '{cmd}'",
                        )
                    )

        # Check for assignment '=' instead of equality '==' in where clauses
        where_lines = [line for line in lines if "where" in line]
        for w_line in where_lines:
            # Check unquoted single equals
            unquoted = re.sub(r"'[^']*'|\"[^\"]*\"", "", w_line)
            if re.search(r"(?<![=!<>~])=(?![=~])", unquoted):
                issues.append(
                    ValidationIssue(
                        severity="error",
                        code="INVALID_KQL_EQUALITY",
                        message="Invalid single '=' operator in KQL where clause (use '==' or '=~')",
                    )
                )

        return issues

    def _validate_cql(self, query: str) -> List[ValidationIssue]:
        """Validate CrowdStrike Falcon CQL / LogScale syntax."""
        issues: List[ValidationIssue] = []
        # CQL queries typically consist of key-value predicates or pipelined stages
        stages = _split_unquoted_pipe(query)
        if len(stages) > 1:
            for stage in stages:
                if not stage:
                    issues.append(
                        ValidationIssue(
                            severity="error",
                            code="EMPTY_CQL_PIPE",
                            message="Empty pipe stage in CQL query",
                        )
                    )
        # CQL treats unquoted '//' as a line comment (e.g. empty regex 'field=//i').
        for kind, text, _ in _scan_query_segments(query):
            if kind == "code" and "//" in text:
                issues.append(
                    ValidationIssue(
                        severity="error",
                        code="CQL_COMMENT_OR_EMPTY_REGEX",
                        message="Unquoted '//' starts a comment in CQL (empty regex?)",
                    )
                )
                break
        return issues

    def _validate_leql(self, query: str) -> List[ValidationIssue]:
        """Validate Rapid7 InsightIDR LEQL syntax."""
        issues: List[ValidationIssue] = []
        stripped = query.strip()
        if not (stripped.startswith("where(") and stripped.endswith(")")):
            issues.append(
                ValidationIssue(
                    severity="error",
                    code="LEQL_OUTER_WRAPPER_MISSING",
                    message="Rapid7 InsightIDR LEQL queries must be enclosed in 'where(...)'",
                )
            )

        # LEQL requires uppercase AND, OR, NOT for boolean operators
        unquoted = re.sub(r"'[^']*'|\"[^\"]*\"|/[^/]+/", "", stripped)
        if re.search(r"\b(and|or)\b", unquoted):
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="LEQL_LOWERCASE_BOOLEAN",
                    message="LEQL prefers uppercase boolean operators (AND, OR)",
                )
            )

        unknown = re.search(r"~~|===|<>|&&|\|\|", _REGEX_LITERAL_RE.sub('""', _LITERALS_RE.sub('""', stripped)))
        if unknown:
            issues.append(ValidationIssue("error", "LEQL_UNKNOWN_OPERATOR", f"LEQL has no operator '{unknown.group()}'"))

        return issues

    def _validate_s1ql(self, query: str) -> List[ValidationIssue]:
        """Validate SentinelOne S1QL Deep Visibility syntax."""
        issues: List[ValidationIssue] = []
        stripped = query.strip()

        # Check for lowercase boolean conjunctions outside quoted values
        unquoted = re.sub(r"'[^']*'|\"[^\"]*\"", "", stripped)
        if re.search(r"\b(and|or)\b", unquoted):
            issues.append(
                ValidationIssue(
                    severity="error",
                    code="S1QL_LOWERCASE_BOOLEAN",
                    message="SentinelOne S1QL requires uppercase boolean operators (AND, OR)",
                )
            )

        return issues

    def _validate_spl(self, query: str) -> List[ValidationIssue]:
        """Validate Splunk SPL search processing language syntax."""
        issues: List[ValidationIssue] = []
        # If piped search commands are used, validate command keywords
        stages = _split_unquoted_pipe(query)
        if len(stages) > 1:
            for stage in stages[1:]:
                if not stage:
                    issues.append(
                        ValidationIssue(
                            severity="error",
                            code="EMPTY_SPL_PIPE",
                            message="Empty pipe '|' stage in Splunk SPL query",
                        )
                    )
                    continue
                if re.match(r"(?i)^search\s+(?:or|and)\b", stage.strip()):
                    issues.append(ValidationIssue("error", "SPL_MISSING_OPERAND", "SPL search starts with a binary operator"))
                cmd = stage.split()[0].lower()
                if cmd not in self.SPL_VALID_COMMANDS:
                    issues.append(
                        ValidationIssue(
                            severity="warning",
                            code="UNKNOWN_SPL_COMMAND",
                            message=f"Unrecognized Splunk pipe command '{cmd}'",
                        )
                    )

        # Check for lowercase explicit boolean operators outside quotes
        unquoted = re.sub(r"'[^']*'|\"[^\"]*\"", "", query)
        if re.search(r"\b(and|or)\b", unquoted):
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="SPL_LOWERCASE_BOOLEAN",
                    message="Splunk SPL requires uppercase boolean operators (AND, OR)",
                )
            )

        return issues

    def _validate_eql(self, query: str) -> List[ValidationIssue]:
        """Validate Elastic Security EQL query syntax."""
        issues: List[ValidationIssue] = []
        stripped = query.strip()
        first_token = stripped.split()[0].lower() if stripped.split() else ""

        if "SigmaRegularExpression(regexp=" in query or "<SpecialChars.WILDCARD_" in query:
            issues.append(ValidationIssue("error", "EQL_UNRENDERED_VALUE", "EQL contains an unconverted Sigma value"))

        if first_token not in self.EQL_EVENT_CATEGORIES:
            issues.append(
                ValidationIssue(
                    severity="error",
                    code="INVALID_EQL_EVENT_CATEGORY",
                    message=f"EQL query must begin with a valid event category or 'any' (found '{first_token}')",
                )
            )

        if " where " not in stripped and not stripped.startswith("sequence"):
            issues.append(
                ValidationIssue(
                    severity="error",
                    code="MISSING_EQL_WHERE",
                    message="EQL query missing required 'where' clause",
                )
            )

        return issues
