# pip: PyPI only

autohotfix judges a pip update by its facts on pypi.org (age, yanked, exists), so it installs
from pypi.org and nothing else, and only replaces copies that came from PyPI (decision 0002,
amended 2026-12-05):

- A package is replaced only when the installed copy is PyPI's own build of its version: its
  `METADATA` file must match the digest PyPI publishes for that release. A private package
  (from any index or command), a local build, an old `.egg-info` install, or a version PyPI
  does not have is refused (`provenance: ...`), so a same-name release on PyPI never
  replaces it. Update those
  yourself.
- A tree whose pip config (any `pip.conf` the owner's pip reads) or `requirements.txt` names
  another index, a `find-links` source, `--no-index`, an editable install, a direct URL or a
  local path is refused early (`source: ...`).
- The dry run, the install and a rollback ignore every pip config file and `PIP_*` variable
  and use `https://pypi.org/simple/` only. Proxy, certificate and trusted-host settings in
  pip config are not used either: a host that reaches PyPI only through one ends did-not-run.
- Every package to install must be a wheel on `files.pythonhosted.org` whose sha256 PyPI
  publishes for that release, or the row is refused (`artifact: ...`). pip then installs it
  with `--require-hashes` from a short-lived `.autohotfix-hashes-<tag>.txt` in the tree, so no
  other file can be installed. `pip freeze` still prints `name==version`.
