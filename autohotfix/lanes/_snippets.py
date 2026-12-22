# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Fixed scripts run on a target by the venv python. Constants only: no value is ever
formatted into them (decision 0043); inputs arrive as argv. The NODE_* ones run under node
(npm lane)."""

# argv[1] = manifest path. Prints ONE JSON line:
#   {"manifest": [size, mtime_ns, sha256hex], "installed": [[name, version], ...]}
# names are PEP 503-normalised and sorted; the first distribution found for a name wins
# (the one an import would see). Any error exits non-zero with nothing on stdout.
FINGERPRINT_SNIPPET = """\
import hashlib, json, os, re, sys
from importlib import metadata
try:
    p = sys.argv[1]
    st = os.stat(p)
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(65536), b""):
            h.update(b)
    seen = {}
    for d in metadata.distributions():
        n, v = d.metadata["Name"], d.version
        if not isinstance(n, str) or not n or not isinstance(v, str) or not v:
            raise ValueError("distribution without name or version")
        seen.setdefault(re.sub(r"[-_.]+", "-", n).lower(), v)
    out = {
        "manifest": [st.st_size, st.st_mtime_ns, h.hexdigest()],
        "installed": sorted([k, v] for k, v in seen.items()),
    }
except Exception as e:
    sys.stderr.write("fingerprint failed: %r\\n" % (e,))
    sys.exit(3)
sys.stdout.write(json.dumps(out) + "\\n")
"""

# No argv. Prints the interpreter's version as X.Y.Z and a newline: what pip compares a release's
# Requires-Python with.
PYTHON_VERSION_SNIPPET = """\
import sys
sys.stdout.write("%d.%d.%d\\n" % sys.version_info[:3])
"""

# argv[1] = JSON {"targets": {name: version}, "replaced": {name: [requires_dist, ...]}}.
# Decision 0009: for every installed distribution (first found per name wins), take its own
# Requires-Dist, or replaced[name] when that package is being changed (it is then reported at
# its target version). A marker is evaluated against this interpreter's environment with
# extra="" (so an extras-only requirement never applies, `... or extra == "x"` may). One naming a
# target whose specifier excludes the target version is one blocked entry. Prints ONE JSON line
#   {"blocked": [[target, dependent, dependent_version, specifier], ...]}
# with canonical names, sorted and unique. Uses only the stdlib and pip's vendored
# `packaging`: if that cannot be imported, exit 3; any other error exits 4 (naming the
# distribution at fault). Writes nothing (the lane also passes -B).
DEPENDENTS_SNIPPET = """\
import sys
sys.dont_write_bytecode = True
import json
from importlib import metadata
try:
    from pip._vendor.packaging.requirements import Requirement
    from pip._vendor.packaging.utils import canonicalize_name
    from pip._vendor.packaging.version import Version
    from pip._vendor.packaging import markers as _markers
except Exception as e:
    sys.stderr.write("pip's vendored packaging is not importable: %r\\n" % (e,))
    sys.exit(3)
try:
    arg = json.loads(sys.argv[1])
    if not isinstance(arg, dict) or set(arg) != {"targets", "replaced"}:
        raise ValueError("argument keys are not exactly targets, replaced")
    targets = {canonicalize_name(k): Version(v) for k, v in arg["targets"].items()}
    shown = {canonicalize_name(k): str(v) for k, v in arg["targets"].items()}
    replaced = {}
    for k, v in arg["replaced"].items():
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            raise ValueError("replaced requirements are not a list of strings")
        replaced[canonicalize_name(k)] = v
    env = dict(_markers.default_environment(), extra="")
    seen = set()
    blocked = set()
    for d in metadata.distributions():
        where = str(getattr(d, "_path", None) or "?")
        try:
            md = d.metadata
            name = md.get("Name") if md is not None else None
            version = md.get("Version") if md is not None else None
            if not isinstance(name, str) or not name or not isinstance(version, str) or not version:
                raise ValueError("distribution without name or version")
            where = "%s %s (%s)" % (name, version, where)
            key = canonicalize_name(name)
            if key in seen:
                continue
            seen.add(key)
            if key in replaced:
                reqs, version = replaced[key], shown.get(key, version)
            else:
                reqs = (md.get_all("Requires-Dist") or []) if md is not None else []
            for line in reqs:
                req = Requirement(line)
                if req.marker is not None and not req.marker.evaluate(env):
                    continue
                t = canonicalize_name(req.name)
                if t not in targets or t == key:
                    continue
                if not req.specifier.contains(targets[t], prereleases=True):
                    blocked.add((t, key, version, str(req.specifier)))
        except Exception as e:
            raise ValueError("distribution %s: %r" % (where, e)) from e
    out = {"blocked": sorted([list(b) for b in blocked])}
except Exception as e:
    sys.stderr.write("dependents check failed: %r\\n" % (e,))
    sys.exit(4)
sys.stdout.write(json.dumps(out) + "\\n")
"""

# node, argv[1..] = file paths. Prints ONE JSON line: a list with each file's sha256 hex, or
# null when the file does not exist (ENOENT). Any other error exits 3 with nothing on stdout.
NODE_FINGERPRINT_SNIPPET = """\
const fs = require("fs"), crypto = require("crypto");
let out;
try {
  out = process.argv.slice(1).map((p) => {
    try {
      return crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
    } catch (e) {
      if (e && e.code === "ENOENT") return null;
      throw e;
    }
  });
} catch (e) {
  process.stderr.write("fingerprint failed: " + String(e) + "\\n");
  process.exit(3);
}
process.stdout.write(JSON.stringify(out) + "\\n");
"""

# node, argv[1] = tree path, argv[2] = JSON list of lock paths (node_modules/...). Prints ONE
# JSON line {path: version | null}: the `version` of <tree>/<path>/package.json, null when
# that file does not exist. A file without a string version, or any other error, exits 3
# with nothing on stdout. Reads only.
NODE_VERSIONS_SNIPPET = """\
const fs = require("fs"), path = require("path");
let out = {};
try {
  const tree = process.argv[1];
  const paths = JSON.parse(process.argv[2]);
  if (!Array.isArray(paths)) throw new Error("paths is not a list");
  for (const p of paths) {
    if (typeof p !== "string" || !p.startsWith("node_modules/")) throw new Error("bad path");
    let raw;
    try {
      raw = fs.readFileSync(path.join(tree, p, "package.json"), "utf8");
    } catch (e) {
      if (e && e.code === "ENOENT") { out[p] = null; continue; }
      throw e;
    }
    const v = JSON.parse(raw).version;
    if (typeof v !== "string" || !v) throw new Error(p + ": no version");
    out[p] = v;
  }
} catch (e) {
  process.stderr.write("versions failed: " + String(e) + "\\n");
  process.exit(3);
}
process.stdout.write(JSON.stringify(out) + "\\n");
"""

# argv[1] = JSON list of PEP 503-normalised names. Decision 0002 (amended 2026-12-05, B5
# review R1): the sha256 of each one's installed METADATA file, which pip copies byte for byte
# from the wheel, so it equals the core-metadata digest PyPI publishes for a wheel installed
# from PyPI. The first distribution found per name wins (as FINGERPRINT_SNIPPET). Prints ONE
# JSON line {"metadata": {name: [version, sha256hex | null]}}; null = the install has no
# wheel METADATA file (an .egg-info or other legacy install: no file there, or a single-file
# .egg-info; an .egg-info that does hold a METADATA file is hashed and compared like any copy);
# a name not installed is absent. Any other error exits 4 with nothing on stdout.
# Reads only (the lane also passes -B).
METADATA_SNIPPET = """\
import hashlib, json, os, re, sys
from importlib import metadata
try:
    want = json.loads(sys.argv[1])
    if not isinstance(want, list) or not all(isinstance(x, str) for x in want):
        raise ValueError("argument is not a list of names")
    want = set(want)
    seen = set()
    out = {}
    for d in metadata.distributions():
        n, v = d.metadata["Name"], d.version
        if not isinstance(n, str) or not n or not isinstance(v, str) or not v:
            raise ValueError("distribution without name or version")
        key = re.sub(r"[-_.]+", "-", n).lower()
        if key in seen:
            continue
        seen.add(key)
        if key not in want:
            continue
        base = getattr(d, "_path", None)
        if base is None:
            raise ValueError("%s: no dist-info path" % key)
        h = hashlib.sha256()
        try:
            f = open(os.path.join(str(base), "METADATA"), "rb")
        except (FileNotFoundError, NotADirectoryError):
            out[key] = [v, None]
            continue
        with f:
            for b in iter(lambda: f.read(65536), b""):
                h.update(b)
        out[key] = [v, h.hexdigest()]
except Exception as e:
    sys.stderr.write("metadata digest failed: %r\\n" % (e,))
    sys.exit(4)
sys.stdout.write(json.dumps({"metadata": out}) + "\\n")
"""

# No argv. Prints ONE JSON line [platform, arch, libc]: the host facts npm itself filters optional
# packages by (npm-install-checks). libc is "glibc", "musl" or null (not proven).
NODE_PLATFORM_SNIPPET = """\
let libc = null;
if (process.platform === "linux" && process.report) {
  process.report.excludeNetwork = true;
  const r = process.report.getReport();
  const so = r.sharedObjects || [];
  if (r.header && r.header.glibcVersionRuntime) libc = "glibc";
  else if (so.some((f) => f.includes("libc.musl-") || f.includes("ld-musl-"))) libc = "musl";
}
process.stdout.write(JSON.stringify([process.platform, process.arch, libc]) + "\\n");
"""
