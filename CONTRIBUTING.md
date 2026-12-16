# Contributing to Dausos

Thank you for your interest in Dausos.

## License of contributions

By submitting a contribution, you agree that it is licensed under the
license of the repository you contribute to: the Apache License 2.0 for
the code repositories, as provided in Section 5 of that license, and
CC-BY-4.0 for the dausos repository.

## Developer Certificate of Origin (DCO)

Every commit must be signed off under the Developer Certificate of
Origin 1.1 (https://developercertificate.org):

    git commit -s

This adds "Signed-off-by: Your Name <your@email>" and confirms that you
have the right to submit the contribution. Pull requests with unsigned
commits cannot be merged. Please use your real name and a working e-mail.

If you contribute on behalf of your employer, make sure you are
authorised to do so.

## License headers

New files start with an SPDX license line matching the repository and a
copyright line naming you, or your employer if it owns your work:

    // SPDX-License-Identifier: Apache-2.0
    // Copyright (c) 2026 Jane Doe

Use the comment style of the file type. Files owned by Netflow UAB (Surfshark) carry
`Copyright (c) 2026 Netflow UAB (Surfshark)`. Do not change or remove existing copyright lines.

## AI-assisted contributions

You remain responsible for your contribution and
confirm under the DCO that you have the right to submit it.

## How to contribute

Nobody pushes to `main`. Changes arrive as pull requests, are reviewed by
Maintainers and Steering Committee members, and are merged and tagged by
the Steering Committee.

1. Fork the repository and create a branch from `main` for one change:
   `fix/short-topic` or `feature/short-topic`.
2. Commit with `git commit -s` (DCO, above). Keep the branch rebased on
   `main` and the pull request small: one topic, with its tests and the
   documentation it touches.
3. Add a line under `[Unreleased]` in CHANGELOG.md for every change a
   user of this repository would notice: new or changed behaviour,
   options, APIs, fixes, dependencies. Internal refactoring and test
   changes need no entry.
4. Describe the pull request: what changed, why, how it was tested, and
   which documents were updated. Link the issue if there is one.
5. Open the pull request against `main`. CI must pass. Two reviewers,
   Maintainers or Steering Committee members, neither of them the
   author, approve it; they may ask for changes first.
6. The Steering Committee merges it. Only the Steering Committee merges to
   `main` and creates version tags. A release is a tag on `main`: CI
   builds the Go binaries from it; the Windows driver package is built
   and signed offline (GOVERNANCE.md, section 4).

Work that spans several pull requests happens on a feature branch in the
official repository, opened by a Maintainer. To contribute to such work,
open your pull request against that feature branch instead of `main`. The
same two-reviewer rule applies, and a Maintainer merges it into the
feature branch; the Steering Committee merges the feature branch into
`main` when it is complete. Open feature branches are listed in the
repository's branches; ask in an issue if you are unsure where a change
belongs.

Changes to the protocol itself start as a proposal (GOVERNANCE.md,
section 5), before any code.
The specification repository, dausos, is changed only by the
Steering Committee: a pull request there is a proposal, reviewed in
public and merged, amended or declined by the Steering Committee.

## Governance

Maintainers and Steering Committee members review and approve; the
Steering Committee merges to `main` and tags versions. Contributing does not grant any governance role.
See [GOVERNANCE.md](https://github.com/surfshark/dausos/blob/main/GOVERNANCE.md); the current Steering Committee and
Maintainers are listed in [MAINTAINERS.md](https://github.com/surfshark/dausos/blob/main/MAINTAINERS.md).

## Security issues

Do not report vulnerabilities in public issues. See [SECURITY.md](SECURITY.md).
