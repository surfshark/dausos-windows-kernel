# Security Policy

## Reporting a vulnerability

Please do not report security vulnerabilities in public issues.
Report them by e-mail to security@surfshark.com.

Please include a description, affected versions and steps to reproduce.

## What to expect

- We aim to acknowledge every report and keep you informed.
- We agree a disclosure date with you once we understand the issue, and
  publish an advisory with the fix; actively exploited issues are fixed
  first.

## Coordinated disclosure

We may notify maintainers of other Dausos implementations before public
disclosure, under embargo.

## Audits

Cure53 audited the Dausos protocol, its architecture and its cryptography in
February and March 2026 (report NOR-29; white-box source audit and
penetration test, five work packages, sixteen person-days). Eight findings
were in scope, all Medium severity or lower, none Critical or High; most
were fixed and verified before the report. The management summary is
public: https://surfshark.com/media/NOR-29-summary.pdf. It confirms the
protocol's post-quantum key exchange and authentication, the latter added
as a post-audit fix and verified by Cure53. The design has moved on since
the report: it describes TLS authentication as a classic certificate plus
an ML-DSA signature over a client challenge, where the current protocol
uses an ML-DSA-87 certificate chain alone, and the exchange now uses
ML-KEM-1024 with P-384.

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.1.x   | Yes       |

## Safe harbour

We will not pursue legal action against researchers who act in good faith,
follow this policy, avoid privacy violations and service disruption, and
give us reasonable time to respond.
