import argparse
import ast
import io
import os
import re
import sys
import tokenize

BLOCK_OPENER = re.compile(
    r"^\s*(?:async\s+def|def|class|if|elif|else|for|while|try|except|finally|with)\b.*:\s*$"
)
ENCODING_LINE = re.compile(r"^[ \t\f]*#.*?coding[:=][ \t]*[-\w.]+")


def _docstring_nodes(tree):
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        first = node.body[0] if node.body else None
        if (
            isinstance(first, ast.Expr)
            and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)
        ):
            found.append((node, first))
    return found


def _remove_docstrings(source, tree):
    lines = source.splitlines(keepends=True)
    drop = set()
    inserts = {}
    for owner, doc in _docstring_nodes(tree):
        drop.update(range(doc.lineno - 1, doc.end_lineno))
        if len(owner.body) == 1 and not isinstance(owner, ast.Module):
            indent = " " * doc.col_offset
            inserts[doc.lineno - 1] = f"{indent}pass\n"
    out = []
    for index, line in enumerate(lines):
        if index in inserts:
            out.append(inserts[index])
        if index not in drop:
            out.append(line)
    return "".join(out)


def _remove_comments(source):
    lines = source.splitlines(keepends=True)
    cut = {}
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type == tokenize.COMMENT:
            row, col = token.start
            if row <= 2 and ENCODING_LINE.match(token.line):
                continue
            if row == 1 and token.string.startswith("#!"):
                continue
            cut[row - 1] = col
    out = []
    for index, line in enumerate(lines):
        if index in cut:
            kept = line[: cut[index]].rstrip()
            if not kept:
                continue
            line = kept + "\n"
        out.append(line)
    return "".join(out)


def _tidy(source):
    out = []
    blank = 0
    for line in source.splitlines():
        if not line.strip():
            blank += 1
            if not out or BLOCK_OPENER.match(out[-1]):
                continue
            if blank > 2:
                continue
            out.append("")
            continue
        blank = 0
        out.append(line.rstrip())
    while out and not out[-1]:
        out.pop()
    return "\n".join(out) + "\n"


def _normalised_dump(tree):
    for owner, doc in _docstring_nodes(tree):
        owner.body.remove(doc)
        if not owner.body:
            owner.body.append(ast.Pass())
    return ast.dump(tree)


def strip_python(source):
    tree = ast.parse(source)
    before = _normalised_dump(ast.parse(source))
    result = _tidy(_remove_comments(_remove_docstrings(source, tree)))
    if _normalised_dump(ast.parse(result)) != before:
        raise ValueError("stripping would change the program, file left alone")
    return result


def strip_shell(source):
    kept = []
    for number, line in enumerate(source.splitlines(), 1):
        stripped = line.lstrip()
        if stripped.startswith("#") and not (number == 1 and stripped.startswith("#!")):
            continue
        kept.append(line.rstrip())
    return _tidy("\n".join(kept))


HANDLERS = {".py": strip_python, ".sh": strip_shell}


def collect(paths):
    for path in paths:
        if os.path.isdir(path):
            for root, dirs, names in os.walk(path):
                dirs[:] = [d for d in dirs if d not in {".git", "__pycache__", "node_modules"}]
                for name in sorted(names):
                    if os.path.splitext(name)[1] in HANDLERS:
                        yield os.path.join(root, name)
        elif os.path.splitext(path)[1] in HANDLERS:
            yield path


def main(argv=None):
    parser = argparse.ArgumentParser(description="Remove comments and docstrings from .py and .sh files.")
    parser.add_argument("paths", nargs="*", default=["blackbox", "tests", "scripts"])
    parser.add_argument("--check", action="store_true", help="only list files that would change")
    args = parser.parse_args(argv)

    changed = 0
    failed = 0
    for path in collect(args.paths):
        with open(path, encoding="utf-8") as fh:
            original = fh.read()
        try:
            result = HANDLERS[os.path.splitext(path)[1]](original)
        except (SyntaxError, ValueError) as exc:
            print(f"skipped {path}: {exc}", file=sys.stderr)
            failed += 1
            continue
        if result == original:
            continue
        changed += 1
        print(("would change " if args.check else "stripped ") + path)
        if not args.check:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(result)
    print(f"{changed} file(s) {'to change' if args.check else 'changed'}, {failed} skipped")
    return 1 if failed or (args.check and changed) else 0


if __name__ == "__main__":
    sys.exit(main())
