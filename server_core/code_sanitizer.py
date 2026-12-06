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
    """Return zero-based line indexes occupied by standalone string expressions.

    These are module/class/function docstrings and other bare triple-quoted
    string statements.  A string used as a value, argument, return value or
    collection element is an AST child of another expression and is preserved.
    Same-line constructs such as ``def f(): "doc"`` are deliberately left alone
    because removing them could remove executable syntax.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        # Tokenization below will report the syntax failure consistently.
        return set()
    lines: set[int] = set()

    def visit(node) -> None:
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            start = max(0, int(getattr(node, "lineno", 1)) - 1)
            end = int(getattr(node, "end_lineno", getattr(node, "lineno", 1))) - 1
            source_lines = source.splitlines()
            if start < len(source_lines):
                before = source_lines[start][: int(getattr(node, "col_offset", 0))].strip()
                end_col = int(getattr(node, "end_col_offset", len(source_lines[end])))
                after = source_lines[end][end_col:].strip()
                if not before and (not after or after.startswith("#")):
                    lines.update(range(start, end + 1))
        for child in ast.iter_child_nodes(node):
            visit(child)

    visit(tree)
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
    tokens = []
    removed = len(string_lines)
    try:
        for tok in tokenize.generate_tokens(io.StringIO(normalized).readline):
            if tok.type == tokenize.COMMENT:
                removed += 1
                continue
            tokens.append((tok.type, tok.string))
        stripped = tokenize.untokenize(tokens)
    except (tokenize.TokenError, IndentationError, SyntaxError) as exc:
        raise ValueError(f"cannot tokenize Python source: {exc}") from exc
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
