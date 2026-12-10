# Security policy

Keynest holds credentials for other systems, so security reports get priority.

## Reporting a vulnerability

**Do not open a public issue, discussion or pull request for a security problem.**

Report it privately through GitHub: **Security → Report a vulnerability** on this repository
(<https://github.com/nguyentanduyen/Keynest/security/advisories/new>).

Please include:

- the Keynest version or commit, and how it is deployed (Docker, native, behind which proxy);
- what an attacker can do and what they need first (an agent token, an admin account, network access…);
- steps or a proof of concept to reproduce it;
- any logs, with real secrets removed.

What to expect:

- an acknowledgement within 3 working days;
- an assessment and a planned fix date within 10 working days;
- a fix, a GitHub security advisory and credit in the release notes (unless you prefer to stay anonymous).

Please give us a reasonable time to release a fix before you disclose the issue publicly.

## Supported versions

Only the latest release and the `main` branch receive security fixes.

## Scope

In scope, for example: reading a secret or a stored OAuth token through the agent gateway or the admin API, bypassing allow/deny rules, the token scope or the IP allowlist, SSRF past the network guard, secrets leaking into responses or logs, breaking the audit log hash chain without detection, authentication, session, CSRF or 2FA bypasses.

Out of scope: attacks that need full control of the host or the master key, denial of service by flooding requests, missing hardening on a deployment that ignores [docs/DEPLOY.md](../docs/DEPLOY.md) (for example the admin UI exposed to the internet without HTTPS), and vulnerabilities in upstream services that Keynest only forwards to.

The security design and threat model are described in [docs/SECURITY.md](../docs/SECURITY.md) (Vietnamese).
