# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Fixed scripts run on a target by the venv python. Constants only: no value is ever
formatted into them (decision 0043); inputs arrive as argv."""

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
