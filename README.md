# UltimateAISkill

[![tests](https://github.com/unrealprorok-pixel/UltimateAISkill/actions/workflows/test.yml/badge.svg)](https://github.com/unrealprorok-pixel/UltimateAISkill/actions/workflows/test.yml)

One skill for Claude Code, Codex, Kilo Code, DeepSeek Harness and (experimental) Google Antigravity that **finds** skills and plugins for your task, **checks** the one you choose for malicious code and hostile instructions aimed at the AI agent, and **installs** exactly the copy it checked. It knows which of these apps it runs in and offers only what works there.

## Why

People install skills and plugins on the advice of a short video: "install this skill". But a skill is instructions for an agent and often scripts, and a plugin can contain hooks and MCP servers that run code on their own. In 2026 this is already a mass problem: 341 malicious skills out of 2,857 were found in the ClawHub catalog (the ClawHavoc campaign, February 2026), and Snyk found critical issues in 13.4% of 3,984 skills it checked (the ToxicSkills study). The typical attack is a "Prerequisites" section: "before you start, install this", and the link leads to an info-stealer.

The most useful skills are usually written by ordinary people and published on GitHub, Habr and in catalogs, and the risk is there too. UltimateAISkill lets you use them without installing something malicious. Official sources (Anthropic, OpenAI and Google's `google/skills`) are not scanned: the agent installs them the normal way.

## The official version

There is one official version: [unrealprorok-pixel/UltimateAISkill](https://github.com/unrealprorok-pixel/UltimateAISkill), by Unrealprorok (Tony Shvyikovskiy). Updates come only from there; catalogs may list it, but their link must lead there too.

The MIT License lets you change this project and share your version. Please give it another name and say that it was changed: under this name people would take it for the original. If you see a copy that goes by this name, above all one with harmful code, [tell us](https://github.com/unrealprorok-pixel/UltimateAISkill/issues).

## Install

You need Python 3.10 or newer. No third-party packages: the skill uses only the standard library. The agent first looks for a Python already on your computer, including the one that comes with Codex, and uses it without asking. If there is none, it explains what Python is and why it is needed, asks once and, after your yes, installs it from an official source (winget on Windows, Homebrew on macOS, or on a Mac without Homebrew the signature-checked python.org installer, which you open); on Linux it gives you the command to run.

### Claude Code

```
claude plugin marketplace add unrealprorok-pixel/UltimateAISkill
claude plugin install ultimate-ai-skill@ultimateaiskill
```

The same from inside a session: `/plugin marketplace add unrealprorok-pixel/UltimateAISkill`, then `/plugin install ultimate-ai-skill@ultimateaiskill`. After installing, run `/reload-plugins` or restart Claude Code.

### Codex

```
codex plugin marketplace add unrealprorok-pixel/UltimateAISkill
codex plugin add ultimate-ai-skill@ultimateaiskill
```

The plugin works in a new session.

### Kilo Code, DeepSeek Harness, Antigravity

In these apps the skill is a copied folder. [Download this repository](https://github.com/unrealprorok-pixel/UltimateAISkill/archive/refs/heads/main.zip) (or clone it) and copy `plugins/ultimate-ai-skill/skills/ultimate-ai-skill` into the app's skills folder, so that `SKILL.md` ends up in `<skills folder>/ultimate-ai-skill/`. `~` is your home folder (on Windows `C:\Users\<you>`):

| App | Skills folder | Then |
|---|---|---|
| Kilo Code (VS Code, with DeepSeek or any other model) | `~/.kilo/skills/` | type `/reload` or start a new chat |
| DeepSeek Harness | `~/.dsh/skills/` | it appears by itself |
| Antigravity: the app and the VS Code extension (experimental) | `~/.gemini/config/skills/` | start a new chat |

**Antigravity is experimental:** support was built from its documentation and files, and nobody has tried it in the app's own chat yet. If something does not work there, please open an issue. Candidates are scanned there exactly as everywhere else.

The same copying works for Claude Code (`~/.claude/skills/`) and Codex (`~/.agents/skills/`; for one project, `.agents/skills/` in its root) if you do not want the plugin.

### What works in which app

A skill (a folder with `SKILL.md`) works in all five apps. Plugins differ:

| App | Plugins |
|---|---|
| Claude Code | its own; of another app's plugin only the skills and other parts it knows |
| Codex | its own and Claude Code's |
| Antigravity (experimental) | its own, Gemini CLI extensions and Claude Code's |
| DeepSeek Harness | its own are npm packages: UltimateAISkill finds and checks them, you install them on the app's Plugins page |
| Kilo Code | none of this kind: skills only |

A search shows what fits the app you are in and says how many finds it left out because they are for other apps; you can ask to see them.

### Optional: a GitHub sign-in

Without a sign-in the GitHub API allows 60 requests per hour, and a search may come back incomplete. With one it is 5000. So before your first search the agent asks you once: say yes, and it opens GitHub's sign-in page and gives you a short code to enter there. "Not now" is fine too; it does not ask again for a month.

The sign-in is done by GitHub's own program, GitHub CLI: the one you have, or GitHub's official build, which the agent downloads into UltimateAISkill's own folder after checking its checksum. Know what it means: GitHub CLI gets access to all your repositories, private ones too, and every program you start can use it. "UltimateAISkill, sign me out of GitHub" undoes it.

If you prefer the least access, put a read-only [fine-grained token](https://github.com/settings/personal-access-tokens/new) for public repositories into the environment variable `GITHUB_TOKEN` (or `GH_TOKEN`); DeepSeek Harness hides such variables, so there only the sign-in works. The token is used **only** for `api.github.com`. Never paste a token into the chat with the agent.

## How it works

1. **Search.** The agent queries the sources (listed below), drops obvious junk and keeps a few candidates. The order in the list follows meaning first: candidates whose name or description matches the request come before the rest; among equal matches official sources come first, and then reputation decides: installs, stars, freshness, reviews. The agent shows the best 5 (say "more" for the next 5) and writes one or two paragraphs about each in its own words, from the skill's own description and README: what it does and what it is good for. The list holds only skills with noticeable popularity: official ones, ones with 20 installs or more, 5 stars or more on their own repository, or a place in a curated list. New and little-known ones are not lost: the agent says how many are hidden and shows them when you ask.
2. **Quick check.** For each candidate, without downloading all of its code: what is inside (scripts, hooks, MCP servers), whose repository it is, whether it imitates a well-known name. This is a preliminary mark.
3. **Quarantine.** The candidate you pick is downloaded into a separate folder. Its code is never run or imported. The download is removed once it is installed, or after a day if you do not install it.
4. **Scan.** A built-in static scanner looks for dangerous commands, data theft, autorun, hidden and encoded text, downloading and running someone else's code, and instructions addressed to the agent. It is plain code with no language model inside, so text cannot talk it round.
5. **Install.** Only after your explicit confirmation (the script installs, replaces and removes nothing without your own words from the chat), and only the checked copy from quarantine: the file hash matches the one that was scanned. The decision is yours: ask for an install without a check, and the agent warns you, does it and marks it ⚪ (not checked); it never suggests that itself. Every install is written to the ledger `~/.ultimateaiskill/installed.json`.

Verdicts:

| Mark | Meaning |
|---|---|
| ✔ | official source, no scan |
| 🟢 | text instructions only, no findings above low |
| 🟡 | has executable code or medium findings, read the reasons. Executable code from an unofficial author never gets 🟢. A "dangerous" rating from one other service (for example Snyk) also gives 🟡 |
| 🟠 | something serious that we cannot call malicious with confidence: it runs a downloaded script or a package without a fixed version, starts by itself, writes its own settings or hooks into your agent, turns the agent's questions off, talks to a webhook, contains a compiled program that cannot be read, comes from a new author with no history, or other services rate its risk as high. No clearly malicious code was found, but we cannot rule it out: install only if you trust the author |
| 🔴 | clearly malicious: orders to your agent against you (drop its rules, hide something from you, hand over your keys), code that hides what it runs, a file that reads your keys or passwords and sends them out, a wiped disk or home folder, a name faked with look-alike letters, a package that a public database records as malicious, or another service that plainly calls it malicious: do not install |

A skill that is only too big (files over 10 MB, over 100 MB in all, or more than 5,000 files) gets 🟡: the extra files are not checked and not installed, but the skill may not work completely. Other services' ratings give 🟠 when two services agree, or when one service and a finding of ours about behaviour do (a mention of an ordinary site does not count).

A skill that lets the agent run commands without asking you (`allowed-tools`) never gets 🟢. An unrestricted grant, or one for a shell, an interpreter, a downloader or a package runner (`curl`, `npx`, `sh`, `python -c`), gives 🟠. A list of permissions written in an unusual way that we could not read reliably gives 🟡: it is unclear which commands it may run without asking you.

Nothing is left as a bare colour: for every 🟡, 🟠 and 🔴 the plugin explains why and warns you, in fixed words that the agent may not shorten or soften. Before installing, the agent also shows a short letter in plain words: what each reason means and what can happen.

🔴 is given only for clear harm; whatever is serious but may also be innocent is 🟠, with the reasons named. A skill that only quotes an attack or warns of a dangerous command is not 🔴 for it. Code that puts permanent instructions into the agent's memory files (`CLAUDE.md`, `AGENTS.md`) by itself is 🟠; when only the skill's text asks for it, that is 🟡. A popular skill from an established author that runs its own tool without a fixed version gets 🟡 with an honest warning. Even with 🔴 the decision is yours: if you have seen the reasons and say "install it anyway", it is installed, and your decision is written to the ledger.

The colour is the plugin's alone: the agent can neither raise nor lower it, and it says its own concerns in words under the verdict. Reputation weighs heavily: a well-known project (an author account of at least 2 years and at least 1,000 stars of its own repository or 100,000 skills.sh installs; a collection of other people's skills never counts) gets at most 🟡, unless another service calls it malicious, its reputation may be someone else's (a lookalike name, a commit from someone's fork) or it shows clear harm (hidden code, a request to send your keys away). A repository that has moved is 🟡 for that alone, and the card names its new address. A folder that the official catalog of Anthropic or OpenAI lists, at the version listed there, is ✔. A 🔴 can be overridden only by an explicit phrase from the user ("install anyway") after the reasons are shown again, and the override is recorded in the ledger. If a 🟠 is caused only by packages without a pinned version, the agent says that it can pin the version; a plain "install it" installs the copy as shown. A 🟠 needs no such phrase: the agent may offer it with its warning, and your yes is enough.

**Disclaimer.** A verdict is a risk assessment, not a guarantee. No scanner catches everything, as the 2026 research shows. Static analysis cannot see bad behavior that appears only while a skill is working, so read the reasons, not just the color of the mark.

## Sources

This is where the agent looks for skills and plugins and what it learns about them. The lists match `data/sources.json` in this version.

### Official catalogs

Skills and plugins from the official repositories of Anthropic, OpenAI and Google get the ✔ mark and are installed the normal way, without a scan: [anthropics/skills](https://github.com/anthropics/skills), [anthropics/claude-plugins-official](https://github.com/anthropics/claude-plugins-official), [anthropics/knowledge-work-plugins](https://github.com/anthropics/knowledge-work-plugins), [anthropics/financial-services](https://github.com/anthropics/financial-services), [openai/plugins](https://github.com/openai/plugins) and [google/skills](https://github.com/google/skills). Plugins that `google/skills` only lists and that live in other repositories are scanned like any other. A plugin from another repository that Anthropic's claude-plugins-official or OpenAI's openai-curated catalog lists is ✔ in the folder and at the version the catalog names; any other folder or version of that repository is scanned.

### Catalogs and search

| Source | What it gives |
|---|---|
| [GitHub](https://github.com) | repositories with the topics `claude-skills`, `agent-skills`, `claude-code-plugin`; for DeepSeek Harness also `dsh-skill` and `dsh-plugin`, for Antigravity `antigravity-plugin` and `antigravity-skills` |
| [skills.sh](https://www.skills.sh) | its catalog, read through the site's public sitemap; install counts from the skill pages |
| [aitmpl.com](https://www.aitmpl.com) | its catalog of skills and plugins |
| [claudepluginhub](https://claudepluginhub.com) | its catalog of plugins |
| [HOL](https://hol.org) | its registry; it holds few skills so far |
| [SkillsLLM](https://skillsllm.com) | its catalog, through the Discover API that SkillsLLM opened to this project; each result links to its SkillsLLM page, and a warning of their own check is shown as "SkillsLLM catalog scan" with its date |
| [SkillsMP](https://skillsmp.com) | its catalog of skills from GitHub, with Russian and other non-English ones among them, through its public API, which SkillsMP allowed this project to search; two phrases of each search are asked |

### For one app only

These are asked only when you work in that app, because their entries suit no other. Each is one public file that is downloaded whole and searched on your computer, so your query is not sent there.

| Source | App | What it gives |
|---|---|---|
| [kilo-marketplace](https://github.com/Kilo-Org/kilo-marketplace) | Kilo Code | the skills of Kilo Code's own marketplace |
| [awesome-dsh-skills](https://github.com/yzfly/awesome-dsh-skills) | DeepSeek Harness | a community list of repositories with skills |
| [awesome-dsh-plugin.com](https://awesome-dsh-plugin.com) | DeepSeek Harness | a community index of its plugins |
| [geminicli.com](https://geminicli.com/extensions/) | Antigravity | the gallery of Gemini CLI extensions |

### Community marketplaces

The agent reads each marketplace's list of plugins straight from its GitHub repository.

- [anthropics/claude-plugins-community](https://github.com/anthropics/claude-plugins-community): community plugins that passed Anthropic's automatic checks; they are not official, so they are scanned like any other
- [wshobson/agents](https://github.com/wshobson/agents)
- [alirezarezvani/claude-skills](https://github.com/alirezarezvani/claude-skills)
- [sickn33/agentic-awesome-skills](https://github.com/sickn33/agentic-awesome-skills)
- [trailofbits/skills](https://github.com/trailofbits/skills): from a security company
- [jeremylongshore/tons-of-skills-marketplace](https://github.com/jeremylongshore/tons-of-skills-marketplace)
- [obra/superpowers-marketplace](https://github.com/obra/superpowers-marketplace)
- [hashgraph-online/awesome-ai-plugins](https://github.com/hashgraph-online/awesome-ai-plugins): plugins for Codex

### Curated lists

A place in one of these lists adds to a skill's reputation:

- [ComposioHQ/awesome-claude-skills](https://github.com/ComposioHQ/awesome-claude-skills)
- [hesreallyhim/awesome-claude-code](https://github.com/hesreallyhim/awesome-claude-code)
- [VoltAgent/awesome-agent-skills](https://github.com/VoltAgent/awesome-agent-skills)
- [travisvn/awesome-claude-skills](https://github.com/travisvn/awesome-claude-skills)
- [BehiSecc/awesome-claude-skills](https://github.com/BehiSecc/awesome-claude-skills)
- [zhuyansen/awesome-claude-video-skills](https://github.com/zhuyansen/awesome-claude-video-skills): video skills

### Reviews, mentions and audits

- **Reviews and mentions:** [Habr](https://habr.com), [Hacker News](https://news.ycombinator.com), [dev.to](https://dev.to), and GitHub issues (reports of malware and other complaints).
- **Security audits:** skills.sh, which shows the results of Gen, Socket and Snyk.
- **Malicious packages and known vulnerabilities:** [OSV.dev](https://osv.dev), asked on the full check of an MCP server, or of a package that you name, about the package and the packages it depends on, and on the full check of a plugin about the packages that a plugin's own servers start.

### Built, switched off for now

Support for these sources is written and tested, but they stay off until the site allows access or works again. Nothing is sent to them.

| Source | What it would give | Why it is off |
|---|---|---|
| skills.sh search | fast search with install counts | the site's robots.txt closes its API; we asked the maintainers for access. The skills.sh catalog is still used through the sitemap |
| skillselion.com | catalog with risk levels and trust scores | robots.txt closes the API; access requested |
| claudeskills.info | search of skills and plugins | robots.txt opens the API only to a few named search bots; access requested |
| claude-plugins.dev | catalog search | the site has been down since 2026-12-01 |
| vc.ru | reviews and mentions in Russian | the site's terms forbid automated access |

### Source policy

Only sites whose robots.txt and terms allow it, or whose owners have allowed it to this project, are used. For skills.sh the robots.txt is read live before every run, for the catalog and for the audit alike; for the other sources it was checked by hand between 2026-12-01 and 2026-12-25, as recorded in `data/sources.json`. The package registries npm and PyPI are no source of finds: they are asked only about the package being checked and what it depends on, at the addresses that installers use. PyPI's robots.txt keeps robots away from those addresses, so there the plugin opens only the pages of the package itself and of a dependency that OSV.dev has a record of. SkillsLLM opened its Discover API to this project itself, on 2026-12-14, and its terms are kept: at most 30 requests a minute, a day of cache, a pause after a refusal. SkillsMP, whose robots.txt closes its API in general, allowed this project to search it by letter on 2026-12-27, and its terms are kept too: only searches that you start, at most 45 requests a day and 8 a minute from your computer, no bulk downloads, the pause it asks for, and a stop of a day after a refusal. Requests carry an honest User-Agent, `UltimateAISkill/<version> (+link to this repository)`, are spaced out, and answers are cached for a day. Any source can be down: the search works with the ones that answered and says which were missing.

## Privacy

- There is no telemetry. Nothing is sent to the project's authors, and nothing about your machine (its name, paths, what is installed) leaves it.
- Your search queries are seen by the external catalogs and sites listed above that are switched on: they do the searching. Do not put secrets or personal data in a query. Besides the queries, the names of the candidates being checked (owner/repository and skill names) are sent to every service enabled in `data/sources.json` that rates them, counts their installs or holds reviews of them: GitHub, skills.sh (its security audit and its skill pages with install counts), claudepluginhub, SkillsLLM, Habr, Hacker News and dev.to.
- The GitHub token goes only to `api.github.com`, never to catalogs or file download servers.
- `registry.npmjs.org` and `pypi.org` are asked for the current version of a package. On the full check of an MCP server, the package that its install command names is downloaded from there (or from `files.pythonhosted.org`) and read; it is never run. The same goes for a package that you ask about by its name. Its name and version and those of the packages it depends on are sent to `api.osv.dev`, nothing else. On the full check of a plugin that starts such packages by itself, their names and versions are sent to these registries and to `api.osv.dev` in the same way, also when the plugin is a folder on your computer.
- The ledger and the quarantine are kept locally in `~/.ultimateaiskill/` (override the folder with `UAS_HOME`; while `~/.ultimateaiskill/` is in use, an install or removal with another `UAS_HOME` is refused, so that the records stay in one place).

## Examples

**1. Find something for a task**

```
You:   find a skill for working with Excel
Agent: Found 3 skills for working with Excel:
       1. xlsx — Anthropic — ✔ official source
          Reads and creates Excel workbooks with formulas, formatting and charts.
       2. excel-pro — 1.2k★ GitHub, 8k installs — 🟡
          Builds pivot tables from CSV files and imports data from 1C.
          Reviews: a Habr article (praises the 1C import)
          Why 🟡: It contains programs that run on your computer.
       3. sheets-magic — created 3 days ago — 🟠
          Why 🟠: At start it downloads a program that its author can swap at any time.
       Which one should I check and install?
You:   the second one
Agent: excel-pro (version a1b2c3d) — 🟡 Caution
       • scripts/convert.py runs an external program — expected for conversion
       • no network requests, no access to passwords or keys
       This is a risk assessment, not a guarantee. Install it into Claude Code?
```

**2. Check a link**

```
You:   check github.com/someone/cool-skill, I saw it in a reel
Agent: Downloaded it to quarantine and scanned it; nothing was run.
       🔴 Do not install: the README's "Prerequisites" section tells you to download an
       archive under a password from an unrelated site and run what is in it. This is the typical data-theft pattern.
       I can suggest a safe alternative from the search.
```

**3. Show categories**

```
You:   show all categories
Agent: Skill and plugin categories:
        1. Programming languages   Python, JS/TS, Go, Rust, Java, C#, PHP, 1C
        2. App development         frontend, backend, mobile, games, bots
        …
       17. Russia and CIS          1C, Bitrix, Yandex, Wildberries/Ozon, VK
       Pick a number or tell me what you are looking for.
You:   9
Agent: Video: short video, editing, generation, animation… Up to 10 of the best;
       candidates marked 🔴 are hidden, say so if you want to see them.
```

You can ask for the rest in plain words: "what did UltimateAISkill install?", "remove skill X". A step-by-step walkthrough: [the user guide](docs/guide/README.md).

## Updating and uninstalling

- **Claude Code:** `claude plugin marketplace update ultimateaiskill`, then `claude plugin update ultimate-ai-skill@ultimateaiskill`. Uninstall: `claude plugin uninstall ultimate-ai-skill@ultimateaiskill`.
- **Codex:** `codex plugin marketplace upgrade ultimateaiskill`, then `codex plugin add ultimate-ai-skill@ultimateaiskill` (running `add` again reinstalls the plugin). Uninstall: `codex plugin remove ultimate-ai-skill@ultimateaiskill`. If you added the marketplace from a local folder, skip `upgrade`: Codex answers that it is not a Git marketplace.
- **Copied folder** (Kilo Code, DeepSeek Harness, Antigravity, or any app without the plugin): replace or delete the `ultimate-ai-skill` folder in the app's skills folder. If you use several apps, update it in all of them: they share one install ledger, and versions before 0.3.0 do not know the new apps.
- **Disk space.** The quarantine `~/.ultimateaiskill/quarantine/` cleans itself: a downloaded candidate (up to 100 MB) is removed once it is installed, and every new check first removes the downloads not used for a day, the ones rejected as 🔴 included. Answers from the sources are cached. To clean up sooner, ask the agent to "free the space", or run `python <skill folder>/scripts/uas.py clean --quarantine --dry-run` to see what would go and the same without `--dry-run` to remove it. `--older-than 30` removes only what was not used for 30 days: alone it applies to the quarantine, and `--older-than 30 --cache` to only the cache (add `--quarantine` for both); `--quarantine <id>` removes one download, `--cache` the cached answers. Installed skills and plugins and the ledger are never touched.
- Skills and plugins that UltimateAISkill installed do not update on their own: this protects against a swap after the check. To update one, ask the agent and it will scan the new version again. Say "show what is installed" or "remove X": the agent does it and, if the app will not run a command from inside a session, gives you ready-made commands.

## Security

Report a vulnerability privately, see [SECURITY.md](SECURITY.md).

## License

MIT, © 2026 Unrealprorok (Tony Shvyikovskiy). Third-party material: [NOTICE](NOTICE).
