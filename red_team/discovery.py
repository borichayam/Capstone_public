"""Bounded, read-only Python AST discovery. Never imports the analyzed source.

Edges are syntactic call/dependency candidates, NOT proven taint or control flow.
Only symbol names, locations and hashes are retained; literals/bodies are not.
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
from pathlib import Path

METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
EXCLUDED = {"tests", "__pycache__", ".git", ".venv", "node_modules"}
MAX_FILES = 500
MAX_BYTES = 1_000_000
MAX_DEPTH = 8
MAX_NODES = 120


def name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = name(node.value)
        return f"{base}.{node.attr}" if base else ""
    return ""


def literal(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def sink_kind(symbol):
    leaf = symbol.rsplit(".", 1)[-1]
    if leaf == "trigger_rpi_scan":
        return "scanner_dispatch"
    if symbol in {"eval", "exec", "os.system", "pickle.loads"} or symbol.startswith("subprocess."):
        return "code_or_process_execution"
    if leaf in {"execute", "executemany", "executescript"}:
        return "database_operation"
    if symbol.startswith(("httpx.", "requests.", "urllib.")) or leaf in {"send", "urlopen"}:
        return "outbound_network_candidate"
    if leaf in {"open", "write_text", "write_bytes", "unlink"}:
        return "filesystem_operation"
    return None


def discover(source_root: Path) -> dict:
    root = source_root.resolve()
    if not root.is_dir():
        raise ValueError("source root must be an existing directory")
    modules, functions, diagnostics, hashes = {}, {}, [], []
    paths = sorted(p for p in root.rglob("*.py") if not EXCLUDED.intersection(p.relative_to(root).parts))
    if len(paths) > MAX_FILES:
        diagnostics.append({"reason": "file_limit", "limit": MAX_FILES})
    for path in paths[:MAX_FILES]:
        rel = path.relative_to(root).as_posix()
        if path.is_symlink() or not path.resolve().is_relative_to(root) or path.stat().st_size > MAX_BYTES:
            diagnostics.append({"file": rel, "reason": "unsafe_or_oversized_file"})
            continue
        try:
            raw = path.read_bytes()
            tree = ast.parse(raw)
        except (SyntaxError, UnicodeError, OSError, ValueError, RecursionError) as exc:
            diagnostics.append({"file": rel, "reason": type(exc).__name__})
            continue
        module = ".".join((root.name, *path.relative_to(root).with_suffix("").parts))
        if module.endswith(".__init__"):
            module = module[:-9]
        aliases = {}
        package = module if path.name == "__init__.py" else module.rpartition(".")[0]
        for node in tree.body:
            if isinstance(node, ast.Import):
                for item in node.names:
                    aliases[item.asname or item.name.split(".")[0]] = item.name if item.asname else item.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom):
                try:
                    base = importlib.util.resolve_name("." * node.level + (node.module or ""), package) if node.level else node.module or ""
                except (ImportError, ValueError):
                    continue
                for item in node.names:
                    aliases[item.asname or item.name] = f"{base}.{item.name}"
        modules[module] = (tree, aliases, rel)
        hashes.append((rel, hashlib.sha256(raw).hexdigest()))
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions[f"{module}.{node.name}"] = (module, node)

    def resolve(module, symbol):
        first, _, rest = symbol.partition(".")
        aliases = modules[module][1]
        if first in aliases:
            return aliases[first] + ("." + rest if rest else "")
        local = f"{module}.{symbol}"
        return local if local in functions else symbol

    def location(symbol):
        module, node = functions[symbol]
        return {"file": modules[module][2], "line": node.lineno, "function": symbol}

    def trace(entry):
        queue, seen, edges, boundaries, sinks = [(entry, [entry], 0)], set(), [], [], []
        truncated = False
        while queue and len(seen) < MAX_NODES:
            symbol, chain, depth = queue.pop(0)
            if symbol in seen:
                continue
            seen.add(symbol)
            module, node = functions[symbol]
            # Walk defaults (Depends), annotations (Annotated), and function body.
            # Nested definitions are deliberately not resolved as executable calls.
            nodes = list(node.args.defaults) + [x for x in node.args.kw_defaults if x]
            nodes += [a.annotation for a in node.args.args + node.args.kwonlyargs if a.annotation]
            nodes += node.body
            calls = []
            def visit(n):
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                    return
                if isinstance(n, ast.Call):
                    calls.append(n)
                for child in ast.iter_child_nodes(n):
                    visit(child)
            for n in nodes:
                visit(n)
            for call in calls:
                callee = resolve(module, name(call.func))
                if not callee:
                    continue
                targets = [callee]
                if name(call.func).rsplit(".", 1)[-1] in {"Depends", "Security"} and call.args:
                    targets.append(resolve(module, name(call.args[0])))
                for target in targets:
                    edge = {"caller": symbol, "callee": target, "call_name": name(call.func),
                            "file": modules[module][2], "line": call.lineno}
                    edges.append(edge)
                    leaf = target.rsplit(".", 1)[-1]
                    if leaf.startswith("require_") or leaf == "get_current_user":
                        boundaries.append({**edge, "kind": "authentication" if leaf == "get_current_user" else "permission_candidate"})
                    kind = sink_kind(target)
                    if kind:
                        sinks.append({**edge, "kind": kind, "chain": chain + [target]})
                    if target in functions and target not in seen:
                        if depth < MAX_DEPTH:
                            queue.append((target, chain + [target], depth + 1))
                        else:
                            truncated = True
        return {"functions": [location(s) for s in sorted(seen)], "edges": edges,
                "boundaries": boundaries, "sinks": sinks, "truncated": truncated or bool(queue)}

    routes = []
    for module, (tree, aliases, rel) in modules.items():
        routers = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and name(node.value.func).rsplit(".", 1)[-1] in {"APIRouter", "FastAPI"}:
                prefix_nodes = [k.value for k in node.value.keywords if k.arg == "prefix"]
                prefix = literal(prefix_nodes[0]) if prefix_nodes else ""
                for target in node.targets:
                    routers[name(target)] = prefix
        for symbol, (owner, node) in functions.items():
            if owner != module:
                continue
            for dec in node.decorator_list:
                if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute) or dec.func.attr not in METHODS:
                    continue
                router = name(dec.func.value)
                route_path = literal(dec.args[0]) if dec.args else next((literal(k.value) for k in dec.keywords if k.arg == "path"), None)
                if router not in routers or routers[router] is None or route_path is None:
                    diagnostics.append({"file": rel, "line": node.lineno, "reason": "dynamic_route_not_resolved"})
                    continue
                path = routers[router] + route_path
                graph = trace(symbol)
                inputs = []
                args = node.args.args + node.args.kwonlyargs
                defaults = [None] * (len(node.args.args) - len(node.args.defaults)) + list(node.args.defaults) + list(node.args.kw_defaults)
                for arg, default in zip(args, defaults):
                    if "{" + arg.arg + "}" in path:
                        kind = "path"
                    elif isinstance(default, ast.Call) and name(default.func).rsplit(".", 1)[-1] in {"Depends", "Security"}:
                        kind = "dependency"
                    elif isinstance(default, ast.Call):
                        kind = name(default.func).rsplit(".", 1)[-1].lower()
                    else:
                        kind = "body_or_query_candidate"
                    inputs.append({"name": arg.arg, "kind": kind, "annotation": name(arg.annotation)})
                routes.append({"method": dec.func.attr.upper(), "path": path, **location(symbol),
                               "inputs": inputs, **graph})
    return {"source_fingerprint": hashlib.sha256(repr(hashes).encode()).hexdigest(),
            "files_analyzed": len(hashes), "functions_indexed": len(functions),
            "routes": sorted(routes, key=lambda r: (r["path"], r["method"], r["function"])),
            "diagnostics": diagnostics,
            "limitations": ["Python AST only; decorators are candidate routes until runtime registration is checked.",
                            "Call chains are syntactic hypotheses, not proven data flow or guard dominance.",
                            "Dynamic dispatch, nested functions, router-level dependencies and include prefixes are not fully resolved.",
                            "SQL/file/network sinks are review signals, not confirmed vulnerabilities."]}
