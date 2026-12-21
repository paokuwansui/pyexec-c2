"""Central Python source sanitizer for every code path sent to implants."""
from __future__ import annotations

import ast
import hashlib
import io
import tokenize
from dataclasses import dataclass


@dataclass(frozen=True)
class SanitizedCode:
    source: str
    original_hash: str
    stripped_hash: str
    removed_tokens: int


def _standalone_string_lines(source: str) -> set[int]:
    """Return line indexes of true module/class/function docstrings only.

    Bare string expressions inside ``if``/``try``/loops are executable
    statements and must not be removed.  A sole string in a function/class
    body is kept as well, otherwise removing it would create an empty body.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return set()
    lines: set[int] = set()

    def mark_docstring(node) -> None:
        body = getattr(node, "body", None) or []
        if not body:
            return
        first = body[0]
        if not isinstance(first, ast.Expr) or not isinstance(first.value, ast.Constant) or not isinstance(first.value.value, str):
            return
        # A function/class whose only statement is its docstring remains valid
        # only if the string is retained.
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and len(body) == 1:
            return
        start_line = max(0, int(getattr(first, "lineno", 1)) - 1)
        end_line = int(getattr(first, "end_lineno", getattr(first, "lineno", 1))) - 1
        source_lines = source.splitlines()
        if start_line < len(source_lines):
            before = source_lines[start_line][: int(getattr(first, "col_offset", 0))].strip()
            end_col = int(getattr(first, "end_col_offset", len(source_lines[end_line])))
            after = source_lines[end_line][end_col:].strip()
            if not before and (not after or after.startswith("#")):
                lines.update(range(start_line, end_line + 1))

    mark_docstring(tree)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            mark_docstring(node)
    return lines


def strip_comments(source: str, filename: str = "<implant>") -> SanitizedCode:
    """Remove tokenizer-recognized comments and standalone string docstrings.

    String literals, f-strings, assigned multiline strings, and ``#`` or
    triple quotes inside a string are preserved exactly as Python values.
    The result is compiled before being returned; invalid code is rejected.
    """
    if not isinstance(source, str):
        raise TypeError("source must be str")
    normalized = source.replace("\r\n", "\n").replace("\r", "\n")
    original = normalized
    string_lines = _standalone_string_lines(normalized)
    if string_lines:
        normalized = "\n".join(
            line for index, line in enumerate(normalized.splitlines())
            if index not in string_lines
        ) + ("\n" if normalized.endswith("\n") else "")
    removed = len(string_lines)
    comment_spans: dict[int, list[tuple[int, int]]] = {}
    try:
        for tok in tokenize.generate_tokens(io.StringIO(normalized).readline):
            if tok.type == tokenize.COMMENT:
                removed += 1
                comment_spans.setdefault(tok.start[0] - 1, []).append((tok.start[1], tok.end[1]))
    except (tokenize.TokenError, IndentationError, SyntaxError) as exc:
        raise ValueError(f"cannot tokenize Python source: {exc}") from exc
    # Remove only the exact comment character spans.  Rebuilding the entire
    # token stream with tokenize.untokenize() corrupts f-string expressions on
    # Python 3.12+ (for example {value!r} becomes {value !r }, which is a
    # SyntaxError on Python 3.6/3.8).  Deleting comment slices preserves the
    # original source text and keeps delivered payloads compatible with older
    # target interpreters.
    if comment_spans:
        lines = normalized.splitlines(keepends=True)
        for line_index, spans in comment_spans.items():
            if line_index < 0 or line_index >= len(lines):
                continue
            line = lines[line_index]
            content = line.rstrip("\r\n")
            ending = line[len(content):]
            for start_col, end_col in sorted(spans, reverse=True):
                start = max(0, min(int(start_col), len(content)))
                end = max(start, min(int(end_col), len(content)))
                content = content[:start] + content[end:]
            lines[line_index] = content + ending
        stripped = "".join(lines)
    else:
        stripped = normalized
    try:
        compile(stripped, filename, "exec")
    except SyntaxError as exc:
        raise ValueError(f"sanitized Python source does not compile: {exc}") from exc
    return SanitizedCode(
        source=stripped,
        original_hash=hashlib.sha256(original.encode("utf-8")).hexdigest(),
        stripped_hash=hashlib.sha256(stripped.encode("utf-8")).hexdigest(),
        removed_tokens=removed,
    )
