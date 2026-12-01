# Security policy

UltimateAISkill is a security tool, so reports about it are welcome.

## How to report

Report privately through GitHub: open the repository's **Security** tab and choose
**Report a vulnerability** (private vulnerability reporting). Please do not open a public
issue or pull request for a vulnerability before it is fixed.

Include what you did, what you expected, what happened, the version (`uaslib.__version__`)
and your operating system. A sample that the scanner misses is most useful as a short file
we can add to the tests.

## In scope

- The scanner misses something dangerous that its rules claim to cover, or gives a green or
  yellow verdict where the written rules require red (including ways to hide text, code or
  archives from it).
- The installer writes, replaces or deletes anything outside the folders it is meant to use
  (the quarantine, the install ledger, the target skills and marketplace folders), or follows
  a link out of them.
- The GitHub token is sent to any host other than `api.github.com`, or is written to a file,
  a log or the output.
- Code of a candidate is executed or imported during search, fetch, scan or show.
- A web page, catalog entry or candidate text can make the tool skip a check or install
  without the user's confirmation.

## Out of scope

- A verdict is a risk assessment, not a guarantee. A malicious skill that a static scanner
  cannot reasonably see, or a skill that behaves badly only after the user runs it, is not a
  vulnerability in this project (reports of new evasion ideas are still welcome as ordinary
  issues once public).
- Problems in the skills, plugins, catalogs or sites the tool finds, or in Claude Code,
  Codex, Python or GitHub themselves.
- Findings that need an attacker who already controls the user's machine or account.
- Denial of service by a very large or slow remote server beyond the limits the tool already
  applies (size, time, request count).

There is no bounty. We aim to acknowledge a report within a few days.
