# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Every ledger kind the package writes, found by an AST walk (decision 0081 r1).

A kind is followed from the writer's argument through string constants, module constants (also
imported ones), f-strings (a formatted part is `*`), conditionals, local assignments, module-level
maps and, for a function parameter, every call of that function. What cannot be followed is
returned as an unresolved site, so a new writer can never be missed silently."""

from __future__ import annotations

import ast
from pathlib import Path

PKG = Path(__file__).resolve().parents[1] / "autohotfix"
WRITERS = {"ledger_append": 0, "ledger_insert": 1, "ledger": 0}  # method -> kind arg index


class _Mod:
    def __init__(self, name: str, tree: ast.Module) -> None:
        self.name, self.tree = name, tree
        self.consts: dict[str, ast.expr] = {}
        self.imports: dict[str, tuple[str, str | None]] = {}  # local -> (module, attr or None)
        for n in tree.body:
            if isinstance(n, ast.Assign) and len(n.targets) == 1:
                t = n.targets[0]
                if isinstance(t, ast.Name):
                    self.consts[t.id] = n.value
                elif isinstance(t, ast.Tuple) and isinstance(n.value, ast.Tuple):
                    for a, v in zip(t.elts, n.value.elts, strict=True):
                        if isinstance(a, ast.Name):
                            self.consts[a.id] = v
            elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.value:
                self.consts[n.target.id] = n.value
        for n in ast.walk(tree):
            if isinstance(n, ast.ImportFrom) and n.module and n.level == 0:
                for a in n.names:
                    self.imports[a.asname or a.name] = (n.module, a.name)
            elif isinstance(n, ast.Import):
                for a in n.names:
                    self.imports[a.asname or a.name] = (a.name, None)


def _modules() -> dict[str, _Mod]:
    out = {}
    for p in sorted(PKG.rglob("*.py")):
        rel = p.relative_to(PKG.parent).with_suffix("")
        name = ".".join(rel.parts).removesuffix(".__init__")
        tree = ast.parse(p.read_text())
        for n in ast.walk(tree):
            for c in ast.iter_child_nodes(n):
                c._parent = n  # type: ignore[attr-defined]
        out[name] = _Mod(name, tree)
    return out


def _func_of(node: ast.AST) -> ast.FunctionDef | None:
    n = getattr(node, "_parent", None)
    while n is not None and not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
        n = getattr(n, "_parent", None)
    return n


class Unresolved(Exception):
    pass


class Resolver:
    def __init__(self) -> None:
        self.mods = _modules()
        self.seen: set[tuple[int, str]] = set()
        self.bad: list[str] = []

    def _mod_attr(self, mod: str, attr: str, elt0: bool) -> set[str]:
        m = self.mods.get(mod)
        if m is None:
            # `from autohotfix.x import y` where y is a submodule: handled by Attribute
            raise Unresolved(f"{mod}.{attr}")
        if attr in m.consts:
            return self.expr(m.consts[attr], m, None, elt0)
        if attr in m.imports:
            src, a = m.imports[attr]
            if a is not None:
                return self._mod_attr(src, a, elt0)
        raise Unresolved(f"{mod}.{attr}")

    def expr(self, e: ast.expr, m: _Mod, fn, elt0: bool = False) -> set[str]:
        key = (id(e), str(elt0))
        if key in self.seen:
            return set()
        self.seen.add(key)
        try:
            return self._expr(e, m, fn, elt0)
        finally:
            self.seen.discard(key)

    def _expr(self, e, m, fn, elt0) -> set[str]:
        if isinstance(e, ast.Constant):
            if e.value is None:
                return set()
            if isinstance(e.value, str) and not elt0:
                return {e.value}
        if isinstance(e, ast.Tuple) and elt0:
            return self.expr(e.elts[0], m, fn)
        if isinstance(e, ast.JoinedStr) and not elt0:
            return {"".join(v.value if isinstance(v, ast.Constant) else "*" for v in e.values)}
        if isinstance(e, ast.IfExp):
            return self.expr(e.body, m, fn, elt0) | self.expr(e.orelse, m, fn, elt0)
        if (
            isinstance(e, ast.Subscript)
            and isinstance(e.slice, ast.Constant)
            and e.slice.value == 0
        ):
            return self.expr(e.value, m, fn, True)
        if isinstance(e, ast.Subscript) and isinstance(e.value, ast.Name):
            d = m.consts.get(e.value.id)
            if isinstance(d, ast.Dict):  # a module-level map: every value
                out = set()
                for v in d.values:
                    out |= self.expr(v, m, None, elt0)
                return out
        if isinstance(e, ast.Attribute) and isinstance(e.value, ast.Name):
            imp = m.imports.get(e.value.id)
            if imp is not None:
                mod = imp[0] if imp[1] is None else f"{imp[0]}.{imp[1]}"
                return self._mod_attr(mod, e.attr, elt0)
        if isinstance(e, ast.Name):
            if fn is not None:
                assigns = [
                    a.value
                    for a in ast.walk(fn)
                    if isinstance(a, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == e.id for t in a.targets)
                ]
                if assigns:
                    out: set[str] = set()
                    for v in assigns:
                        out |= self.expr(v, m, fn, elt0)
                    return out
                params = [a.arg for a in (*fn.args.posonlyargs, *fn.args.args)]
                kw = [a.arg for a in fn.args.kwonlyargs]
                if e.id in params or e.id in kw:
                    return self._callers(fn, e.id, elt0)
            if e.id in m.consts:
                return self.expr(m.consts[e.id], m, None, elt0)
            if e.id in m.imports and m.imports[e.id][1] is not None:
                return self._mod_attr(*m.imports[e.id], elt0)  # type: ignore[arg-type]
        raise Unresolved(f"{m.name}: {ast.unparse(e)}")

    def _callers(self, fn, param: str, elt0: bool) -> set[str]:
        pos = [a.arg for a in (*fn.args.posonlyargs, *fn.args.args)]
        idx = pos.index(param) if param in pos else None
        out: set[str] = set()
        defaults = dict(zip(pos[len(pos) - len(fn.args.defaults) :], fn.args.defaults))
        defaults |= {a.arg: d for a, d in zip(fn.args.kwonlyargs, fn.args.kw_defaults) if d}
        found = False
        home = self._mod_of(fn)
        for m in self.mods.values():
            for c in ast.walk(m.tree):
                if not (isinstance(c, ast.Call) and self._calls(c, m, home, fn.name)):
                    continue
                found = True
                arg = next((k.value for k in c.keywords if k.arg == param), None)
                if arg is None and idx is not None and idx < len(c.args):
                    if any(isinstance(a, ast.Starred) for a in c.args[: idx + 1]):
                        raise Unresolved(f"{m.name}:{c.lineno}: starred call to {fn.name}")
                    arg = c.args[idx]
                if arg is None:
                    if param in defaults:
                        out |= self.expr(defaults[param], self._mod_of(fn), None, elt0)
                    continue
                try:
                    out |= self.expr(arg, m, _func_of(c), elt0)
                except Unresolved as u:
                    self.bad.append(str(u))
        if not found:
            raise Unresolved(f"no caller of {fn.name}")
        return out

    @staticmethod
    def _calls(c: ast.Call, m: _Mod, home: _Mod, name: str) -> bool:
        """`c` calls `home`'s function `name`: by name in `home` or when imported from it, or as
        an attribute of `home` imported as a module."""
        f = c.func
        if isinstance(f, ast.Name) and f.id == name:
            return m is home or m.imports.get(name) == (home.name, name)
        if isinstance(f, ast.Attribute) and f.attr == name and isinstance(f.value, ast.Name):
            imp = m.imports.get(f.value.id)
            if imp is None:
                return False
            mod = imp[0] if imp[1] is None else f"{imp[0]}.{imp[1]}"
            return mod == home.name
        return False

    def _mod_of(self, fn) -> _Mod:
        for m in self.mods.values():
            if any(n is fn for n in ast.walk(m.tree)):
                return m
        raise Unresolved(fn.name)


def _data_kinds(r: Resolver, m: _Mod, c: ast.AST) -> set[str] | None:
    """Kinds carried as data to a writer: `<x>.evidence.append((kind, payload))` (recorded by
    `record_result` from the plan's evidence) and a `"_kind"` entry of a payload dict (popped
    by the CLI lane before it records). None when `c` is neither."""
    fn = _func_of(c)
    if (
        isinstance(c, ast.Call)
        and isinstance(c.func, ast.Attribute)
        and c.func.attr == "append"
        and isinstance(c.func.value, ast.Attribute)
        and c.func.value.attr == "evidence"
    ):
        return r.expr(c.args[0], m, fn, True)
    if isinstance(c, ast.Dict):
        for k, v in zip(c.keys, c.values, strict=True):
            if isinstance(k, ast.Constant) and k.value == "_kind":
                return r.expr(v, m, fn)
    if (
        isinstance(c, ast.Assign)
        and len(c.targets) == 1
        and isinstance(c.targets[0], ast.Subscript)
        and isinstance(c.targets[0].slice, ast.Constant)
        and c.targets[0].slice.value == "_kind"
    ):
        return r.expr(c.value, m, fn)
    return None


def written_kinds(via_data: frozenset[str]) -> tuple[set[str], list[str]]:
    """(kinds, unresolved sites). A site in `via_data` takes its kind from data that
    `_data_kinds` collects (the plan's evidence, a payload's `_kind`)."""
    r = Resolver()
    kinds: set[str] = set()
    bad: list[str] = []
    for m in r.mods.values():
        if m.name == "autohotfix.state.store":  # the writers themselves
            continue
        for c in ast.walk(m.tree):
            try:
                got = _data_kinds(r, m, c)
            except Unresolved as u:
                bad.append(str(u))
                continue
            if got is not None:
                kinds |= got
                continue
            if not (isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute)):
                continue
            meth = c.func.attr
            if meth == "append_run_summary":
                kinds.add("run_summary")
                continue
            if meth not in WRITERS or (meth == "ledger" and len(c.args) != 3):
                continue
            idx = WRITERS[meth]
            if len(c.args) <= idx:
                continue
            fn = _func_of(c)
            try:
                kinds |= r.expr(c.args[idx], m, fn)
            except Unresolved as u:
                bad.append(str(u))
    return kinds, [b for b in bad + r.bad if b not in via_data]
