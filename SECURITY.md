# Security policy

autohotfix changes software on production servers, so we treat security
reports as urgent.

## Reporting a vulnerability

Please **do not** open a public issue. Email **security@autohotfix.com** with:

- what you found and where (file, function, version or commit);
- steps to reproduce, or a proof of concept;
- what an attacker could do with it.

You can also use GitHub's private vulnerability reporting on this repository
("Security" tab → "Report a vulnerability").

We aim to acknowledge reports within 3 business days and to agree a
disclosure date with you. We credit reporters who want to be credited.

## Supported versions

Only the newest release gets security fixes. A fix ships as a new release:
the appliance never updates autohotfix itself (its nightly patch covers its
Alpine packages only, and it never contacts us), so it does not tell you about
one. Watch [autohotfix.com/download](https://autohotfix.com/download) or the repository's
`v<version>` tags, then upgrade as the README's "Upgrading"
section says (a new VM from the new system disk, with a copy of your data disk
taken first).
