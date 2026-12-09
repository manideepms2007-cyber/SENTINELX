"""AST & Complexity AI Code Optimizer for Python, JavaScript/TypeScript, Java, and SQL."""

from __future__ import annotations

import ast
import difflib
import re
from dataclasses import dataclass

from sentinelx_ai.code_fixer import detect_language


@dataclass(frozen=True)
class OptimizationItem:
    category: str
    title: str
    line_number: int
    complexity_before: str
    complexity_after: str
    impact: str
    explanation: str

    def to_dict(self) -> dict[str, object]:
        return {
            "category": self.category,
            "title": self.title,
            "line_number": self.line_number,
            "complexity_before": self.complexity_before,
            "complexity_after": self.complexity_after,
            "impact": self.impact,
            "explanation": self.explanation,
        }


def _leading_indent(line: str) -> str:
    return line[: len(line) - len(line.lstrip(" \t"))]


def _optimize_python_code(code: str) -> tuple[str, list[OptimizationItem]]:
    lines = code.splitlines()
    new_lines = list(lines)
    items: list[OptimizationItem] = []

    try:
        tree = ast.parse(code)
    except SyntaxError:
        return code, items

    string_vars: set[str] = set()
    empty_str_init_line: dict[str, int] = {}
    used_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            used_names.add(node.id)
        if isinstance(node, ast.Assign):
            is_str = (
                (isinstance(node.value, ast.Constant) and isinstance(node.value.value, str))
                or isinstance(node.value, ast.JoinedStr)
            )
            if is_str:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        string_vars.add(tgt.id)
                        if isinstance(node.value, ast.Constant) and node.value.value == "":
                            empty_str_init_line.setdefault(tgt.id, getattr(node, "lineno", 0))

    hoisted_regexes: list[str] = []
    regex_counter = 0
    insert_before: dict[int, list[str]] = {}
    insert_after: dict[int, list[str]] = {}
    elem_candidate = "item" if "item" not in used_names else "_item"

    for node in ast.walk(tree):
        if not isinstance(node, ast.For | ast.While):
            continue

        loop_start = getattr(node, "lineno", 1)
        loop_end = getattr(node, "end_lineno", loop_start)
        loop_indent = (
            _leading_indent(new_lines[loop_start - 1])
            if 0 <= loop_start - 1 < len(new_lines)
            else ""
        )
        # 1. Detect `range(len(seq))` pattern on For header
        if (
            isinstance(node, ast.For)
            and isinstance(node.target, ast.Name)
            and isinstance(node.iter, ast.Call)
            and isinstance(node.iter.func, ast.Name)
            and node.iter.func.id == "range"
            and len(node.iter.args) == 1
            and isinstance(node.iter.args[0], ast.Call)
            and isinstance(node.iter.args[0].func, ast.Name)
            and node.iter.args[0].func.id == "len"
            and len(node.iter.args[0].args) == 1
            and isinstance(node.iter.args[0].args[0], ast.Name)
        ):
            idx_var = node.target.id
            seq_name = node.iter.args[0].args[0].id
            hdr_idx = loop_start - 1
            # Check if index variable is only used in `seq_name[idx_var]` reads and not reassigned
            sub_positions: set[int] = set()
            has_write_sub = False
            for inner in ast.walk(node):
                if (
                    isinstance(inner, ast.Subscript)
                    and isinstance(inner.value, ast.Name)
                    and inner.value.id == seq_name
                    and isinstance(inner.slice, ast.Name)
                    and inner.slice.id == idx_var
                ):
                    if isinstance(inner.ctx, ast.Load):
                        sub_positions.add(id(inner.slice))
                    else:
                        has_write_sub = True
            non_sub_uses = sum(
                1
                for inner in ast.walk(node)
                if isinstance(inner, ast.Name)
                and inner.id == idx_var
                and isinstance(inner.ctx, ast.Load)
                and id(inner) not in sub_positions
            )
            if 0 <= hdr_idx < len(new_lines) and not has_write_sub:
                indent = _leading_indent(new_lines[hdr_idx])
                sub_pattern = re.compile(
                    rf"\b{re.escape(seq_name)}\s*\[\s*{re.escape(idx_var)}\s*\]"
                )
                if non_sub_uses == 0:
                    new_lines[hdr_idx] = f"{indent}for {elem_candidate} in {seq_name}:"
                else:
                    new_lines[hdr_idx] = (
                        f"{indent}for {idx_var}, {elem_candidate} in enumerate({seq_name}):"
                    )
                for body_idx in range(hdr_idx + 1, min(len(new_lines), loop_end)):
                    new_lines[body_idx] = sub_pattern.sub(elem_candidate, new_lines[body_idx])
                items.append(
                    OptimizationItem(
                        category="PYTHONIC_ITERATION",
                        title=f"Replace range(len({seq_name})) with direct iteration",
                        line_number=loop_start,
                        complexity_before="O(n) + index overhead",
                        complexity_after="O(n) direct iterator",
                        impact="MEDIUM",
                        explanation=(
                            f"Iterating directly over '{seq_name}' with '{elem_candidate}' checks "
                            "elements without repeated index lookups or range(len(...))."
                        ),
                    )
                )

        # 2. Walk statements inside loop body
        seen_builders: set[str] = set()
        for inner in ast.walk(node):
            # Repeated re.search / re.match / re.findall / re.sub inside loop
            if (
                isinstance(inner, ast.Call)
                and isinstance(inner.func, ast.Attribute)
                and isinstance(inner.func.value, ast.Name)
                and inner.func.value.id == "re"
                and inner.func.attr in {"search", "match", "findall", "sub"}
                and inner.args
                and isinstance(inner.args[0], ast.Constant)
                and isinstance(inner.args[0].value, str)
            ):
                regex_line = getattr(inner, "lineno", loop_start) - 1
                if 0 <= regex_line < len(new_lines):
                    regex_counter += 1
                    const_name = f"_COMPILED_RE_{regex_counter}"
                    pattern_val = inner.args[0].value
                    pattern_repr = repr(pattern_val)
                    hoisted_regexes.append(f"{const_name} = re.compile({pattern_repr})")
                    method_name = inner.func.attr
                    call_rx = re.compile(
                        rf"\bre\.{method_name}\(\s*[rRuU]?(['\"]){re.escape(pattern_val)}\1\s*,\s*"
                    )
                    replaced_line, count = call_rx.subn(
                        f"{const_name}.{method_name}(",
                        new_lines[regex_line],
                        count=1,
                    )
                    if count > 0:
                        new_lines[regex_line] = replaced_line
                    else:
                        rest_args = [ast.unparse(a) for a in inner.args[1:]]
                        indent = _leading_indent(new_lines[regex_line])
                        new_call = f"{const_name}.{method_name}({', '.join(rest_args)})"
                        new_lines[regex_line] = (
                            f"{indent}# Precompiled regex used here -> {new_call}\n"
                            + new_lines[regex_line]
                        )
                    items.append(
                        OptimizationItem(
                            category="REGEX_HOISTING",
                            title="Hoist repeated regex compilation outside loop",
                            line_number=regex_line + 1,
                            complexity_before="O(n) pattern recompilations",
                            complexity_after="O(1) precompiled pattern lookup",
                            impact="HIGH",
                            explanation=(
                                "Precompiling static regex patterns once avoids per-iteration "
                                "regex cache lookups and compilation overhead."
                            ),
                        )
                    )

            # Quadratic string concatenation `result += ...` inside loop
            if (
                isinstance(inner, ast.AugAssign)
                and isinstance(inner.op, ast.Add)
                and isinstance(inner.target, ast.Name)
            ):
                var_name = inner.target.id
                aug_line = getattr(inner, "lineno", loop_start) - 1
                is_str_rhs = (
                    (isinstance(inner.value, ast.Constant) and isinstance(inner.value.value, str))
                    or isinstance(inner.value, ast.JoinedStr | ast.BinOp)
                    or var_name in string_vars
                )
                if 0 <= aug_line < len(new_lines) and is_str_rhs:
                    raw_ln = new_lines[aug_line]
                    if "+=" in raw_ln:
                        indent = _leading_indent(raw_ln)
                        rhs = raw_ln.split("+=", 1)[1].strip()
                        new_lines[aug_line] = (
                            f"{indent}# Collect into list and join to avoid O(n^2) copies\n"
                            f"{indent}{var_name}_parts.append({rhs})"
                        )
                        if var_name not in seen_builders:
                            seen_builders.add(var_name)
                            init_ln = empty_str_init_line.get(var_name)
                            if (
                                init_ln
                                and 0 <= init_ln - 1 < loop_start - 1
                                and _leading_indent(new_lines[init_ln - 1]) == loop_indent
                            ):
                                new_lines[init_ln - 1] = f"{loop_indent}{var_name}_parts = []"
                            else:
                                init_parts = f"[{var_name}] if {var_name} else []"
                                insert_before.setdefault(loop_start - 1, []).append(
                                    f"{loop_indent}{var_name}_parts = {init_parts}"
                                )
                            insert_after.setdefault(loop_end - 1, []).append(
                                f'{loop_indent}{var_name} = "".join({var_name}_parts)'
                            )
                        items.append(
                            OptimizationItem(
                                category="STRING_BUILDER",
                                title=f"Avoid O(n^2) string concatenation on '{var_name}' in loop",
                                line_number=aug_line + 1,
                                complexity_before="O(n^2) immutable reallocations",
                                complexity_after="O(n) list append + ''.join()",
                                impact="HIGH",
                                explanation=(
                                    "Python strings are immutable; accumulating chunks in a list "
                                    "and joining once eliminates quadratic memory copying."
                                ),
                            )
                        )

            # Linear list literal membership `x in [...]` inside loop
            if isinstance(inner, ast.Compare):
                for op, comp in zip(inner.ops, inner.comparators, strict=False):
                    if isinstance(op, ast.In | ast.NotIn) and isinstance(comp, ast.List):
                        cmp_line = getattr(inner, "lineno", loop_start) - 1
                        if 0 <= cmp_line < len(new_lines):
                            elts = ", ".join(ast.unparse(e) for e in comp.elts)
                            set_lit = "{" + elts + "}"
                            old_lit = "[" + elts + "]"
                            if old_lit in new_lines[cmp_line]:
                                new_lines[cmp_line] = new_lines[cmp_line].replace(
                                    old_lit, set_lit, 1
                                )
                            items.append(
                                OptimizationItem(
                                    category="LOOKUP_COMPLEXITY",
                                    title="Convert list membership test in loop to O(1) set lookup",
                                    line_number=cmp_line + 1,
                                    complexity_before="O(n * m) linear scan",
                                    complexity_after="O(n) hashed set lookup",
                                    impact="HIGH",
                                    explanation=(
                                        "Testing membership against a set literal uses hashing "
                                        "instead of scanning every element linearly."
                                    ),
                                )
                            )

    if insert_before or insert_after:
        rebuilt: list[str] = []
        for idx, ln in enumerate(new_lines):
            if idx in insert_before:
                rebuilt.extend(insert_before[idx])
            rebuilt.append(ln)
            if idx in insert_after:
                rebuilt.extend(insert_after[idx])
        new_lines = rebuilt

    if hoisted_regexes:
        insert_idx = 0
        for idx, ln in enumerate(new_lines):
            if ln.strip().startswith(("import ", "from ")):
                insert_idx = idx + 1
        new_lines = new_lines[:insert_idx] + hoisted_regexes + new_lines[insert_idx:]

    return "\n".join(new_lines), items


def _optimize_non_python_code(code: str, lang: str) -> tuple[str, list[OptimizationItem]]:
    lines = code.splitlines()
    new_lines = list(lines)
    items: list[OptimizationItem] = []

    for idx, line in enumerate(lines):
        indent = _leading_indent(line)
        lowered = line.lower()

        if lang == "sql" and re.search(r"\bselect\s+\*\s+from\b", lowered):
            patched = re.sub(
                r"\bSELECT\s+\*\s+FROM\b",
                "SELECT id, created_at /* explicit columns only */ FROM",
                line,
                flags=re.IGNORECASE,
            )
            if "limit " not in lowered:
                patched = patched.rstrip(";") + " LIMIT 100;"
            new_lines[idx] = patched
            items.append(
                OptimizationItem(
                    category="SQL_PROJECTION",
                    title="Replace SELECT * with explicit column projection & LIMIT",
                    line_number=idx + 1,
                    complexity_before="Full row width + unbounded scan",
                    complexity_after="Narrow index/column I/O + bounded rows",
                    impact="HIGH",
                    explanation=(
                        "Selecting only needed columns cuts network payload and allows index-only "
                        "execution plans cleanly."
                    ),
                )
            )
        elif lang in {"javascript", "typescript"} and "await " in line and idx > 0:
            prev = "\n".join(lines[max(0, idx - 3) : idx]).lower()
            if "for (" in prev or "for(" in prev:
                new_lines[idx] = (
                    f"{indent}// OPTIMIZE: Batch independent awaits with Promise.all()\n"
                    + line
                )
                items.append(
                    OptimizationItem(
                        category="ASYNC_CONCURRENCY",
                        title="Eliminate sequential await inside loop (Promise.all)",
                        line_number=idx + 1,
                        complexity_before="Sequential O(n * RTT)",
                        complexity_after="Concurrent O(1 * RTT) bounded batch",
                        impact="HIGH",
                        explanation=(
                            "Independent async calls inside loops serialize network round-trips; "
                            "batching with Promise.all shrinks total latency."
                        ),
                    )
                )
        elif lang in {"javascript", "typescript", "java"} and "+=" in line and idx > 0:
            prev = "\n".join(lines[max(0, idx - 4) : idx]).lower()
            if "for (" in prev or "while (" in prev:
                hint = (
                    "Use Array.join('') instead of += in loop"
                    if lang != "java"
                    else "Use StringBuilder.append() instead of += in loop"
                )
                new_lines[idx] = f"{indent}// OPTIMIZE: {hint}\n{line}"
                items.append(
                    OptimizationItem(
                        category="STRING_BUILDER",
                        title=hint,
                        line_number=idx + 1,
                        complexity_before="O(n^2) string allocation",
                        complexity_after="O(n) buffered append",
                        impact="MEDIUM",
                        explanation="Buffered builders avoid repeated intermediate copies.",
                    )
                )

    return "\n".join(new_lines), items


def optimize_code(
    *,
    code: str,
    language: str | None = "auto",
    file_path: str | None = None,
) -> dict[str, object]:
    """Analyzes and optimizes source code for complexity, allocation, and I/O efficiency."""
    raw_code = code.rstrip("\n")
    detected_lang = detect_language(raw_code, file_path=file_path, hint=language)

    if detected_lang == "python":
        optimized_code, items = _optimize_python_code(raw_code)
    else:
        optimized_code, items = _optimize_non_python_code(raw_code, detected_lang)

    if items:
        has_high = any(item.impact == "HIGH" for item in items)
        before_c = (
            "O(n^2) / repeated allocation or compilation"
            if has_high
            else "Unoptimized linear path"
        )
        after_c = "O(n) single-pass / hoisted or bounded projection"
        summary = (
            f"Applied {len(items)} optimization(s) in {detected_lang} cutting "
            "redundant allocations and hot-loop overhead."
        )
        evaluated = True
    else:
        before_c = "Not measured (no supported bottleneck pattern matched)"
        after_c = "Unchanged"
        summary = (
            f"No automated rewrite applied: no supported AST bottleneck rule matched this "
            f"{detected_lang} snippet."
        )
        evaluated = False

    label = file_path or f"optimized.{detected_lang}"
    diff_lines = list(
        difflib.unified_diff(
            raw_code.splitlines(),
            optimized_code.splitlines(),
            fromfile=f"a/{label}",
            tofile=f"b/{label}",
            lineterm="",
        )
    )

    return {
        "engine": "DETERMINISTIC_AST_CODE_OPTIMIZER",
        "evaluated": evaluated,
        "language": detected_lang,
        "optimizations_count": len(items),
        "estimated_complexity_before": before_c,
        "estimated_complexity_after": after_c,
        "speedup_summary": summary,
        "original_code": raw_code,
        "optimized_code": optimized_code,
        "unified_diff": "\n".join(diff_lines),
        "optimizations": [item.to_dict() for item in items],
        "safety_notice": "AST OPTIMIZER OUTPUT · BENCHMARK & RUN TESTS BEFORE MERGING",
    }
