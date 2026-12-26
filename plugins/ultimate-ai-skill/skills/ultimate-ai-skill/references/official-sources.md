# Official sources

Official sources get ✔, are shown first among equal matches and are **not checked**: the author of UltimateAISkill decided so,
because they come from the makers of the apps and their models. Everything else is checked, however popular.

## What is official

| Source | What it is |
|---|---|
| `anthropics/skills` | Anthropic's skills; its marketplace is `anthropic-agent-skills` |
| `anthropics/claude-plugins-official` | Claude Code's official marketplace `claude-plugins-official` |
| `anthropics/knowledge-work-plugins` | Anthropic's plugins by profession: sales, finance, legal, marketing, HR, support, small business; its marketplace is `knowledge-work-plugins` |
| `anthropics/financial-services` | Anthropic's plugins for finance: analysis, investment banking, equity research, private equity, fund administration, and the ones of partners kept in it (LSEG, S&P Global); its marketplace is `claude-for-financial-services` |
| `openai/plugins` | OpenAI's plugins, home of Codex's official marketplace `openai-curated` |
| `google/skills` | Google's skills and the plugins kept in that repository; no marketplace of it counts |

The list lives in the skill's `data/official.json` and changes only with an update of
UltimateAISkill. You never decide officiality yourself: only the tool's answer counts
(`official: true` from `meta` or `fetch`, mark or verdict `official`, `"skipped": "official"` from
`scan`). A name, a README, a badge, a catalog label or a "verified" claim proves nothing.

## How the tool decides

- The GitHub owner and repository must match the list exactly (case does not matter, look-alike
  letters do: only plain ASCII names match).
- A marketplace counts only when both its name and its home repository are official. Anyone can
  call their own marketplace claude-plugins-official, so the name alone proves nothing.
- A link to a specific commit is official only if that commit is on the official repository's
  default branch.
- A repository that GitHub serves under another name (renamed or moved, answered with a redirect)
  is not official.

## What is not official, and why

- **Forks**, even unchanged ones. Anyone can fork a repository and change it later; the fork keeps
  the original's name and description.
- **Look-alike names**: anthropic-skills under another account, an extra word or letter, Cyrillic
  or other letters that look Latin. Imitating an official source is a known trick.
- **A fork's commit opened through the official address.** GitHub shows a commit that exists only
  in a fork under the parent repository's address, so a link that looks official can lead to
  someone else's code. That is why a commit must be on the official default branch.
- **anthropics/claude-plugins-community.** Anthropic's community mirror: its plugins passed
  Anthropic's automatic checks, which adds to their reputation, but automatic scanners can be
  bypassed, so they are checked like any other.
- **Google's other repositories**, for example the GoogleCloudPlatform plugins that the marketplace file of
  `google/skills` lists: they are checked like any other.
- **An external plugin's own repository**, even when the official marketplace lists it. A direct
  link to it is checked as usual. When `meta` shows `official_alternative`
  (`<name>@claude-plugins-official`), offer to install it through the official marketplace
  instead: that is ✔ and uses the app's own command.

If something about an official source looks wrong (the repository the tool reports is not the one
the user meant, or the user's link points to a fork), stop and tell the user before installing.

## How official sources are installed

- **Skills** (for example a folder of `anthropics/skills` or `google/skills`): `fetch` the folder link (it comes back
  with `official: true`), `scan` answers `"skipped": "official"`, and `install` copies exactly that
  commit.
- **Plugins from an official marketplace** use the app's own command: in Claude Code
  `claude plugin install <name>@claude-plugins-official` (or `/plugin install` inside the session),
  in Codex `codex plugin add <name>@openai-curated`. `fetch` of `<name>@<marketplace>` answers
  `official_plugin` for this reason. A plugin folder fetched from an official repository is
  installed by `install` with the same native command for the app whose official marketplace it
  is; another app that takes plugins gets the quarantined copy (official, so not scanned) through the local
  marketplace (Codex, Claude Code) or its `agy` program (Antigravity). Kilo Code and DeepSeek Harness take no
  such plugins: fetch and install the folders of its skills ([apps.md](apps.md)).
- Ask for the user's confirmation before any of these, as for everything else.
