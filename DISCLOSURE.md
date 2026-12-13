# Coordinated Vulnerability Disclosure Policy

This document states how I handle security issues discovered during the research
published in this repository. It reflects a **defender-first, coordinated**
posture consistent with ISO/IEC 29147 (vulnerability disclosure) and widely used
community norms (e.g. the CERT/CC guide and disclose.io).

## Principles

1. **Authorization first.** I only analyze firmware that is (a) running on a
   device I personally own, (b) publicly published by the vendor, or (c) covered
   by an explicit authorization (a bug-bounty/VDP scope, or a signed engagement).
   I do not test live third-party systems I am not authorized to test.

2. **Coordinate before publishing.** When I find a genuine, previously-unknown
   vulnerability in a shipping product, I report it privately to the vendor (or
   via the relevant bug-bounty/VDP platform or a CERT coordinator) **before** any
   public writeup, and I give them time to remediate.

3. **Reasonable timelines.** Default target: coordinate for up to **90 days**
   from first contact before public disclosure, extendable by mutual agreement
   when a fix is actively in progress. If a vendor is unreachable or
   unresponsive, I escalate through a coordinator (e.g. CERT/CC) rather than
   dropping an uncoordinated 0-day.

4. **Minimize harm.** Public writeups describe the vulnerability class, root
   cause, and defensive lessons. I withhold weaponized, turn-key exploits for
   unpatched issues, and I do not publish material whose main use is attacking
   deployed devices.

5. **No extortion, no resale.** I never sell vulnerabilities to brokers, never
   condition disclosure on payment beyond a program's published bounty, and
   never use access gained during research for any purpose beyond the research
   itself.

## What is published in *this* repository

Everything here analyzes one of:

- **Intentionally-vulnerable training firmware** (OWASP IoTGoat, DVRF). These
  exist to be analyzed and written up; there is no third party to coordinate
  with, so findings are documented in full.
- **Publicly-published vendor firmware**, studied for **component-level CVE
  exposure** — i.e., mapping already-public CVEs to the component versions
  actually shipped in an image. These are *known* issues from public databases,
  not new discoveries, and are cited to their CVE IDs.

If and when this repository gains a writeup for a **newly discovered** issue in a
real product, it will appear only **after** the coordination process above, with
the disclosure timeline documented.

## Contact

Security correspondence: open a GitHub issue requesting a private channel, or
reach me via the LinkedIn profile linked in the README. (I will publish a
dedicated security contact / PGP key alongside the first real coordinated
disclosure.)
