# UltimateAISkill: how to use it

The user guide for version 1.4.1.

UltimateAISkill is a plugin for Claude Code and Codex, and a skill for Kilo Code, DeepSeek Harness and (experimental) Google Antigravity. It knows which app you are talking in and offers what works there. It finds skills and plugins for your task, checks the one you pick for malicious code and dangerous instructions aimed at the AI agent, and installs exactly the copy it checked, only after you say yes. It never runs someone else's code while doing so.

## What you need

- **One of the apps:** Claude Code, Codex (also inside the ChatGPT desktop app), Kilo Code for VS Code, DeepSeek Harness, or Antigravity (the app or the VS Code extension; experimental, see below). Several at once are fine.
- **Python 3.10 or newer.** To check: `python --version`, on Windows also `py -3 --version`. At your first request the agent looks for a Python already on your computer, including the one that comes with Codex, and uses it without asking; it only says which one. If there is none, it explains what Python is and why it is needed, asks once, and after your yes installs it from an official source: winget on Windows, Homebrew on macOS; on a Mac without Homebrew it downloads the python.org installer, checks its signature, and you open it. On Linux it gives you the command to run yourself (it needs your password). You can also install Python yourself from python.org. Without Python the agent can check and install nothing (except official plugins).
- **An internet connection.**
- **Optional: a GitHub sign-in.** Without it GitHub allows 60 requests per hour, which is about three pages of search results; after that the lists show ⚪ (not checked) instead of a safety mark, for up to an hour. The last 10 requests are kept for the full check of the one you choose. With a sign-in it is 5000. Two ways:
  - **A code in the browser.** Before your first search the agent asks you once: press yes (or answer "yes"), enter the short code on the GitHub page that opens, and press Authorize. The work is done by GitHub's own program, GitHub CLI; if you do not have it, the agent downloads the official build into UltimateAISkill's own folder. Know what the sign-in means: it gives that program access to all your GitHub repositories, private ones too, and every program you start can use it, AI agents and installed skills included. "UltimateAISkill, sign me out of GitHub" undoes it. One sign-in serves all the apps on the computer.
  - **A token with the least access**: a [fine-grained token](https://github.com/settings/personal-access-tokens/new) for public repositories only, which is read-only, in the environment variable `GITHUB_TOKEN`; then restart the app. This way does not work in DeepSeek Harness: it hides such variables from the commands it runs.

  Never paste a token into the chat.

## Installing

### If you installed it before

If you installed the plugin from a folder on your computer, or before December 4, 2026, remove the old copy first, or the old version stays.

Claude Code:

```
claude plugin uninstall ultimate-ai-skill@ultimateaiskill
claude plugin marketplace remove ultimateaiskill
```

Codex:

```
codex plugin remove ultimate-ai-skill@ultimateaiskill
codex plugin marketplace remove ultimateaiskill
```

### Claude Code

In a terminal:

```
claude plugin marketplace add unrealprorok-pixel/UltimateAISkill
claude plugin install ultimate-ai-skill@ultimateaiskill
```

Or inside a session: `/plugin marketplace add unrealprorok-pixel/UltimateAISkill`, then `/plugin install ultimate-ai-skill@ultimateaiskill`. After installing, run `/reload-plugins` or restart Claude Code (in VS Code, reload the window).

To check: `claude plugin list` shows `ultimate-ai-skill@ultimateaiskill` with the status enabled.

### Codex

```
codex plugin marketplace add unrealprorok-pixel/UltimateAISkill
codex plugin add ultimate-ai-skill@ultimateaiskill
```

The plugin works in a new session. To check: `codex plugin list` shows `ultimate-ai-skill@ultimateaiskill` as installed, enabled.

### Kilo Code, DeepSeek Harness, Antigravity

1. [Download the repository](https://github.com/unrealprorok-pixel/UltimateAISkill/archive/refs/heads/main.zip) and unpack it.
2. In it, open `plugins/ultimate-ai-skill/skills/`: the folder `ultimate-ai-skill` there is the skill.
3. Copy that folder into the skills folder of your app. If the skills folder does not exist, create it. On Windows `~` is `C:\Users\<you>`.

| App | Skills folder | To see the skill |
|---|---|---|
| Kilo Code | `~/.kilo/skills/` | type `/reload` or start a new chat |
| DeepSeek Harness | `~/.dsh/skills/` | nothing: the app finds it by itself |
| Antigravity (experimental) | `~/.gemini/config/skills/` | start a new chat |

To check: the file `<skills folder>/ultimate-ai-skill/SKILL.md` exists, and the agent answers "what can UltimateAISkill do?".

**Antigravity is experimental.** Support for it was built from its documentation and files; nobody has tried it in the app's own chat yet. If it fails there, tell us what you saw. The security check is the same as in the other apps.

## How to use it

Talk to the agent in plain words, in English or Russian. No special commands are needed. If the agent does not realize you mean UltimateAISkill, name it: "use UltimateAISkill to find…".

At your first request in a session the agent checks that Python is in place. Commands that change something on your computer (installing, removing, cleaning up) need your permission in the app every time. This is on purpose: they cannot be allowed in advance. Claude Code also asks whether it may use this skill: if you choose not to be asked about that again, searching and checking need no more questions. DeepSeek Harness and Codex also ask before a download into the quarantine and a check, because these write outside your project.

### 1. Find a skill for a task

For example: "find a skill for working with Excel", "what should I install to edit videos", "pick a plugin for code review".

What you will see:

- 5 candidates, the closest in meaning first, each with one or two paragraphs: what it does and what it is good for;
- a numbered list with a mark on each (✔, 🟢, 🟡, 🟠 or 🔴, see below; ⚪ if it could not be checked), and for 🟡, 🟠 and 🔴 a reason and a warning;
- MCP servers (programs on your computer that give the agent new tools) in a list of their own after it: the plugin checks them, and on your request your agent installs one the way its author says;
- on "more", the next 5, and 5 more each time you ask, while candidates remain;
- little-known skills (fewer than 20 installs and 5 stars, and not in a curated list) are hidden: the agent says how many there are and shows them when you ask;
- only what works in the app you are in. Skills work in every app, plugins do not (Kilo Code, for example, takes no plugins of this kind). When something was left out because it is for other apps, the agent says how many, and shows them when you ask.

A mark in the list is preliminary: the agent has looked only at the list of files, not at the code. A full check comes before installing, unless you ask to install without one. When the full check gives another colour, the agent says so before asking whether to install.

### 2. Browse the categories

"show skill categories". The agent shows 18 groups, from programming languages and documents to video, marketing and "For Russia and CIS" (1C, Bitrix, Yandex, marketplaces). Name a number to see its subcategories, pick a subcategory to get up to 10 skills. Candidates marked 🔴 are hidden there; ask if you want to see them.

### 3. Check a particular skill

Give a link to GitHub or skills.sh, a name like `plugin@marketplace`, a folder on your computer, or even an install command from a video: "check github.com/…, I saw it in a reel". The agent does not run the command: it takes the link out of it and checks what the link leads to.

No link in the command, only `npx -y some-mcp` or `uvx some-mcp`? Then the agent checks the package by its name: it downloads the package itself from npm or PyPI into the quarantine, reads it, runs nothing and compares it with [OSV.dev](https://osv.dev). The name alone is enough too: "check the package some-mcp". The author's reputation counts only when the repository that the package names installs this very package; otherwise the answer says that nobody vouches for it. If the registry has no such package, do not run the command: anyone can take a free name.

The agent downloads the skill into a separate quarantine folder, runs nothing from it, and shows:

- the verdict and the findings, each with its file and line;
- for 🟡 and 🟠, what the skill can do on your computer (run programs, use the network and so on);
- for 🟡, 🟠 and 🔴, a "Why" block, a "plain words" letter and a warning.

An MCP server is installed by its author's command, which downloads a package from npm or PyPI, not the files on GitHub. So the full check of an MCP server reads that package too and names the version it has read; the agent then installs exactly that version. The bounds: two packages, up to 20 MB each, about a minute in all. What was not read is said. The code of the packages it depends on is not read, but their names and versions are compared with [OSV.dev](https://osv.dev), a public database of malicious packages and known vulnerabilities: for npm the whole chain as far as 10 seconds allow, for PyPI the direct dependencies. A version recorded there as malicious gives 🔴; an ordinary vulnerability gives 🟡 at most, with the version that fixes it. Nothing found there is no guarantee, and the answer says so.

A plugin can start such a package too, through an MCP server of its own. On the full check of a plugin these packages (up to eight) are compared with OSV.dev as well, but not downloaded or read.

### 4. Install

After the check the agent asks one question: install it into the app you are in? If you use other apps on this computer, name them in your answer and it goes there too. By default it installs for all your projects; it can also install into one project (plugins: only in Claude Code). Exactly the checked copy is installed. If you asked for a skill by its name, the agent first says which one it found and where it comes from: a skill of the same name may be someone else's.

- A skill appears in Claude Code at once (otherwise run `/reload-skills`), a plugin after `/reload-plugins` or a restart. In Codex, in a new session. In Kilo Code, after `/reload` or in a new chat. In DeepSeek Harness, by itself. In Antigravity, in a new chat.
- A plugin made for DeepSeek Harness is an npm package. The agent finds and checks it, and you install it yourself on the Plugins page of DeepSeek Harness; the app takes the copy on npm, which we did not check.
- Official skills and plugins (✔) are installed with the app's own command.
- The agent does not offer to install a 🔴 and looks for a safer alternative instead. If you have read the reasons and still want it, say "install anyway": the skill is installed and your decision is written to the ledger.
- If you do not want a check, say so: "install it without a check". The agent warns you, installs it and marks it ⚪ (not checked) in the list of what you installed. It never suggests this itself.
- A 🟠 is installed when you say yes to the agent's question, after its warning.
- If the 🟠 comes only from packages without an exact version, the agent offers to pin the version in the checked copy; after that it is usually 🟡.
- Skills installed this way do not update on their own: this protects against a swap after the check. To update one, say "update X", and the agent checks the new version again.
- If a skill of the same name is installed already, the agent says so and asks whether to replace it; nothing is replaced until you answer yes in the chat. An app that already sees the skill in another app's folder (Kilo Code reads Claude Code's skills) gets no second copy, and neither does a project when the app has the skill for all projects; say so if you want a copy inside the project too.

### 5. What is installed

"what did I install with UltimateAISkill?" The agent shows a list: the name, whether it is a skill or a plugin, the verdict, and where it is installed.

The list holds only what UltimateAISkill itself installed. Skills installed by hand or in other ways are neither shown nor touched.

### 6. Remove

"remove skill X". The agent:

1. names every place it will remove it from (which apps, for all projects or one project) and asks you to confirm in the chat; the removal works only after your answer, never in the same step as the question, and the agent passes your own words along with it;
2. if you changed this skill's files, warns that the changes will be lost and asks again;
3. removes the skill from everywhere it installed it. If removing a skill fails halfway, all its copies are put back.

A skill is deleted for good, not moved to the recycle bin. A plugin is removed with the app's own command; if the app will not run it from the chat, the agent gives you ready-made commands to run yourself. In a new session the removed item is gone.

Only what UltimateAISkill installed can be removed.

### 7. Free up space

The quarantine cleans itself: a checked skill's copy (up to 100 MB) is deleted once it is installed, and every new check first deletes the copies not used for a day, the rejected ones too. If you come back later than that to a skill you did not install, the agent downloads and checks it again. To clean up sooner, say "free up space": the agent shows what will be deleted and deletes it after your yes. Installed skills and the ledger are not touched.

## What the marks mean

| Mark | Meaning |
|---|---|
| ✔ | an official source (Anthropic, OpenAI, Google's `google/skills`) or a folder their official catalog lists at that version, no check is made |
| 🟢 | text instructions only, nothing suspicious |
| 🟡 | has executable code or something questionable: read the reasons. Code from an unofficial author never gets 🟢 |
| 🟠 | something serious that we cannot call malicious with confidence (it runs downloaded code, starts by itself, writes its own settings or hooks into your agent, runs commands without asking you, contains a program that cannot be read, comes from a new author): install only if you trust the author |
| 🔴 | clearly malicious (orders to your agent against you, hidden code, your keys read and sent out, a faked name): installing is not recommended |

A well-known project (an account of at least 2 years and 1,000 stars or 100,000 installs) gets at most 🟡, unless it shows clear harm or its reputation may be someone else's. A repository that has moved to a new address is 🟡 for that alone, and the card names the address. The colour is the plugin's: the agent says its own concerns in words and never changes the colour.

A verdict is a risk assessment, not a guarantee. Read the reasons, not just the colour.

The scanner would rather raise a false alarm than miss something dangerous. So a safe skill sometimes gets 🟠, for example when it gives advice on editing `~/.ssh/config` or package manager settings. We want to hear about such cases, see "What to write down".

## If something goes wrong

- **"Python 3.10 or newer is needed"**: say yes when the agent offers to install it, or install it yourself (see "What you need"). If the agent still cannot find Python after the install, restart the app so that it sees the new Python: in a terminal, close it and open a new one before starting `claude` or `codex`; in VS Code, quit VS Code completely (reloading the window is not enough); a desktop app, quit and open again. Then repeat your request.
- **"The search is incomplete", "GitHub limit"**: wait up to an hour, or sign in to GitHub: see "What you need" above.
- **"A source did not answer"**: the search works with the other sources and says which ones were missing.
- **"No source answered"**: there is no network, or this Python cannot check the sites' certificates; the agent says which. In Codex, allow network access when the agent asks for it.
- **Reviews are slow to collect**: this is normal: Habr allows one request every 10 seconds.
- **The agent does not use UltimateAISkill**: restart the session and name it: "use UltimateAISkill to…".

## Updating or removing UltimateAISkill itself

- **Claude Code:** to update, `claude plugin marketplace update ultimateaiskill`, then `claude plugin update ultimate-ai-skill@ultimateaiskill`; to remove, `claude plugin uninstall ultimate-ai-skill@ultimateaiskill`.
- **Codex:** to update, `codex plugin marketplace upgrade ultimateaiskill`, then `codex plugin add ultimate-ai-skill@ultimateaiskill`; to remove, `codex plugin remove ultimate-ai-skill@ultimateaiskill`.
- **Kilo Code, DeepSeek Harness, Antigravity:** to update, download the repository again and replace the `ultimate-ai-skill` folder; to remove, delete it.

If you use UltimateAISkill in several apps, update it in all of them at once: they share one list of installed items, and versions before 0.3.0 cannot read it once something is installed into one of the new apps.

If the app says the version is already the latest, but you were told that fixes are out, remove the plugin and install it again (see "If you installed it before").

## What to write down while testing

Write everything down: errors, and what you liked or disliked. One note per point:

```
App and version, and the model (for example: Kilo Code 7.8, DeepSeek Flash):
System: Windows / macOS / Linux
What you asked (exact words):
What the agent answered (text or screenshot):
What you expected:
Result: 🐞 bug / 👎 disliked / 👍 liked
```

What to watch for especially:

- whether the skills found fit the task and whether there are enough of them;
- whether the descriptions, reasons and warnings make sense to someone outside IT;
- whether the agent installed anything without your yes, or skipped a check you did not refuse;
- a safe-looking skill with 🟠 or 🔴: send the link and the text of the reason;
- whether installing, the list of installed items and removing work in every app you use;
- whether the agent offered something that does not work in your app;
- how long you waited for an answer.

**Important.** If a suspicious or clearly dangerous skill got 🟢, or the agent installed something without your confirmation, do not post it publicly. Report it privately as described in [SECURITY.md](../../SECURITY.md). Before sending screenshots, make sure they show no tokens, passwords or personal data.
