# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
# Shared by pre-commit, commit-msg and pre-push. Sourced, not executed.
# Caller sets HOOK_DIR (this directory) and calls: gate_setup <hook-name>
# Sets GATE_ROOT, TOP, PY and DENYLIST_PATH (empty when the opt-out is active); exits 2 when
# the denylist is required but unreadable. Run the gate with:
#   PYTHONPATH="$GATE_ROOT" "$PY" -m tools.leak_gate ${DENYLIST_PATH:+--denylist "$DENYLIST_PATH"} ...
# Denylist: $AUTOHOTFIX_DENYLIST, else autohotfix-private/denylist.txt beside the repo.
# It is required. Contributors without one set AUTOHOTFIX_LEAK_NO_DENYLIST=1 (generic rules only).
gate_setup() {
  GATE_ROOT=$(cd "$HOOK_DIR/.." && pwd) || exit 2
  TOP=$(hgit rev-parse --show-toplevel) || exit 2
  DL="${AUTOHOTFIX_DENYLIST:-$TOP/../autohotfix-private/denylist.txt}"
  DENYLIST_PATH=
  if [ "${AUTOHOTFIX_LEAK_NO_DENYLIST:-}" = 1 ]; then
    echo "$1: WARNING: denylist check skipped (AUTOHOTFIX_LEAK_NO_DENYLIST=1); generic rules only" >&2
  elif [ -r "$DL" ]; then
    DENYLIST_PATH=$DL
  else
    echo "$1: denylist not readable: $DL (leak gate DID NOT RUN; set AUTOHOTFIX_DENYLIST or AUTOHOTFIX_LEAK_NO_DENYLIST=1)" >&2
    exit 2
  fi
  PY=python3
  [ -x "$GATE_ROOT/.venv/bin/python" ] && PY="$GATE_ROOT/.venv/bin/python"
  return 0
}

# gate_run <args...>: run the leak gate with the resolved denylist.
gate_run() {
  PYTHONPATH="$GATE_ROOT" "$PY" -m tools.leak_gate ${DENYLIST_PATH:+--denylist "$DENYLIST_PATH"} "$@"
}

# hgit <git args...>: EVERY git command whose output a hook parses goes through here, so a
# setting that could blind the scan is pinned in one place. Replace refs are ignored (a
# `git replace` would otherwise show the hooks a clean commit while the real one is pushed).
hgit() {
  git --no-replace-objects -c core.quotePath=false -c log.showRoot=true "$@"
}

# hlog <git log args...>: `git log` with every output-changing setting pinned: color, external
# diff, textconv, binary attributes, log.showRoot, i18n.logOutputEncoding and rename/copy
# detection (diff.renames=copies would report a new path as a copy, not an addition).
hlog() {
  hgit log --no-color --no-ext-diff --no-textconv --text --root --encoding=UTF-8 --no-renames "$@"
}
