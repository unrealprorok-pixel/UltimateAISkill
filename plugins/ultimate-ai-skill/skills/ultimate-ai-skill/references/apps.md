# Apps: which one you are in, what fits it, how it asks for permission

UltimateAISkill works in five apps. The user gets only what works in the app they talk to you in.

## Which app you are in

`doctor` gives `running_in`. `app` is the id of the app; it is null when the tool cannot tell, and then
`possible` lists the ones it could be. You know which app you are: take your id from this table. The model
does not matter: DeepSeek in Kilo Code is `kilo`, DeepSeek in Claude Code is `claude`.

| Id | App | Skills folder for the user | In a project |
|---|---|---|---|
| `claude` | Claude Code: the terminal, the desktop app, the VS Code extension | `~/.claude/skills` | `.claude/skills` |
| `codex` | Codex: the ChatGPT desktop app, the terminal, the IDE extension | `~/.agents/skills` | `.agents/skills` |
| `kilo` | Kilo Code | `~/.kilo/skills` | `.kilo/skills` |
| `dsh` | DeepSeek Harness | `~/.dsh/skills` | `.dsh/skills` |
| `antigravity` | Antigravity: the app, the VS Code extension, the `agy` program (experimental) | `~/.gemini/config/skills` | `.agents/skills` |

Give your id with every search: `--app <id>`. Two ids (`--app kilo,dsh`) when the user wants something for
both; `--app any` when they want to see everything, whatever app it is for. Without `--app` the tool uses the
app it recognises; when it recognises none, nothing is left out and the warning `app_unknown` says so.

Some folders are read by several apps: Codex, Kilo Code and DeepSeek Harness all read `~/.agents/skills`, and
Kilo Code also reads Claude Code's folder. `also_seen_by` in the install answer names the others: say it in
one line, and do not install a second copy there.

## What fits which app

A skill works in all five. Plugins differ:

| App | Plugins it takes |
|---|---|
| Claude Code | its own format; of a plugin made for another app, only the skills and other parts it knows |
| Codex | its own format and Claude Code's |
| Antigravity | its own format, Gemini CLI extensions and Claude Code's; not a plugin made for Codex only |
| DeepSeek Harness | its own, which are npm packages: found and checked here, installed by the user in the app |
| Kilo Code | none of this kind: skills only |

Every candidate carries `fits`, the ids of the apps it works in. `search` leaves out the ones that do not fit
the app you are in, counts them in `hidden_other_app` and lists the first ten in `other_app[]`. The list's last
line, `closing`, offers them and names their apps:

- RU: «… «другие приложения» — N для Claude Code и Codex.»
- EN: "… "other apps" for N for Claude Code and Codex."

On «другие приложения» / "other apps" show them in the usual list shape, each with its mark (`meta` first), and
say plainly that they will not work in this app.

Plugins of DeepSeek Harness are young: most have few installs and stars and sit in `unproven[]`. When the user asks
for a plugin there and `unproven[]` has items of `kind` `plugin`, say how many there are and offer them first.

A link whose `meta` has a `fits` without your app: say so before the deep check, not after it. The skills inside
(`inventory.skills`, their folders) may still be what the user needs: let them pick one and check that folder.

- `plugin_not_for_app` from `install`: this app does not load that plugin. `skills[]` names the skills inside
  it and `links[]` the links to them. Offer those; each one is fetched, scanned and installed by its own link.
- `harness_plugin` from `scan` (and `installed_by_dsh` from `install`): a plugin of DeepSeek Harness. Show its
  `tell_user`: the user installs it themselves, on the Plugins page of DeepSeek Harness, by the name in `npm_package`;
  the app takes the copy on npm, which was not checked and may differ from the files we checked. Never install the
  npm package yourself, and never offer to install it into DeepSeek Harness, not even anyway.
- A `warnings[]` line of the install answer about a plugin made for another app: say it before the thanks.

**Antigravity is experimental.** It was built from the app's documentation and files, and nobody has tried it
in the app's own chat yet. The tool says so with `app_experimental` (search) and in `warnings[]` (install).
Tell the user once per session; the security check is the same as everywhere.

- RU: «Поддержка Antigravity пока экспериментальная: в самом приложении её ещё никто не проверял. Если
  что-то не появится, скажите — проверим.»
- EN: "Support for Antigravity is experimental: nobody has tried it in the app itself yet. If something does
  not show up, tell me and we will look."

## How each app asks for permission

Say in one plain sentence why a command needs permission. A denied command stays denied: ask the user, never
look for a way around. Never set `UAS_HOME` or another `UAS_` variable to avoid a permission window (the install
ledger would lose track), never install, copy or remove a skill folder with your own commands, and run
`uninstall <name> --confirm <code> --reply '<their words>'` as a command of its own, only after the user's yes in the chat (run of 1.0.0:
Codex moved `UAS_HOME` to a temporary folder, then removed a skill by hand).

- **Claude Code**: the read-only commands are approved in advance in the form of "Running the scripts", until
  the user's next message; calling the Skill tool again renews that. For `install`, `uninstall`, `pin`, `clean`,
  `sign-in` and `sign-out` the app asks. Its "don't ask again" remembers a command only word for word, but the call of this skill
  for good: when the user complains about many questions, say so.
- **Codex**: the sandbox has no network and cannot write to UltimateAISkill's own folder (`uas_home`), so ask
  for permission (escalation) at once, but never for `doctor`, `categories`, `list` and `show`: they only read files
  of this computer, run them in the sandbox as they are. When your shell tool takes a `prefix_rule`, suggest
  `[<launcher>, <skill folder>/scripts/uas.py, <command>]` for a read-only command, so the user can allow that
  kind of command once. Never suggest one for `install`, `uninstall`, `pin`, `clean`, `sign-in` or `sign-out`, and never
  a shorter prefix. In Windows PowerShell `codex` and `claude` may be blocked scripts ("running scripts is disabled"):
  write `codex.cmd` and `claude.cmd`; never change the execution policy. When you run commands from a program of
  your own (Codex's "code mode": JavaScript that calls the shell), print each answer of `uas.py` whole and read it
  whole: never pick a few of its fields. The run of 1.0.1 on another computer kept only the name, repository and
  mark of each candidate, and the list lost its `card`, warnings, SkillsLLM pages and `how_to_show`. Run the
  commands one at a time, as the steps say, and never search the web instead of `search` to skip a question.
  In a run of 1.0.2 Codex saw every card and still wrote its own table, grouped by topic, with the circles replaced
  by words and merged with its own plugin catalog: the list of `uas.py` is shown as `how_to_show` says, its circles
  are safety marks, not emoji for decoration, and your own finds come after it, apart. In another run the search found nothing, Codex found the sets on the web, ran `meta` on them and showed them under headings of its own, without circles: one you checked with `meta` is in the numbered list as its card, whoever found it; only what you did not check comes after it.
- **DeepSeek Harness**: the sandbox has network, but writes only inside the project. `doctor`, `categories`,
  `search`, `meta`, `reviews`, `show` and `list` work in it as they are. `fetch`, `scan`, `pin`, `install`,
  `uninstall` and `clean` write to `uas_home`: when the answer says that file access was denied, run the same
  command once more with the `sandbox_permissions` value that message offers and your sentence in
  `justification`; the app asks the user. On Windows the shell is PowerShell: use `find_python.cmd`. The app
  hides `GITHUB_TOKEN` and `GH_TOKEN` from commands, so only the sign-in with a code works there (search-guide,
  "Signing in to GitHub"); `sign-in` itself needs the same permission as `fetch`.
- **Kilo Code**: it asks before a command that its settings do not allow yet. The user may allow a read-only
  command for good there; never suggest that for `install`, `uninstall`, `pin`, `clean` or `sign-in`. Its window may offer
  to remember a whole program (`sh *`, `python *`): tell the user once not to choose that, it would allow
  everything that program can do. A no in that window ends your turn at once, with nothing said: write what you
  already have (the list, the verdict) to the user before a command of your own that is not `uas.py`, such as a
  look at the web. Remove a skill only with `uas.py uninstall`, never with a command that deletes its folder.
  Its settings of MCP servers are not `mcpServers` of Claude's apps: in `~/.config/kilo/kilo.jsonc` (one project:
  `kilo.jsonc` in it) `"mcp": {"<name>": {"type": "local", "command": ["uvx", "<package>"], "environment": {"KEY": "..."}}}`,
  a server on the internet `{"type": "remote", "url": "..."}`; `kilo mcp add` does the same.
- **Antigravity**: it asks before a command as its terminal setting says.

## After installing

Retell `installed[].hint` (it is in Russian): what to do when the skill does not show up. In short: Claude
Code shows it at once, else `/reload-skills` (a plugin: `/reload-plugins` or a restart); Codex may need a
restart, and its plugins work in a new session; Kilo Code: `/reload` or a new chat; DeepSeek Harness finds it
by itself; Antigravity: a new chat. The user then just asks for the task in plain words, or names the skill
(`/<name>` in Claude Code, `$<name>` in Codex).

A plugin for Antigravity goes in through its `agy` program. When it is not found here, `manual_commands[]`
holds the command for the user, as for the other apps.

## UltimateAISkill itself in another app

The plugin is for Claude Code and Codex. For the other apps the user copies the `ultimate-ai-skill` folder
into the skills folder above; the project's README says how. All copies share one install ledger in `uas_home`,
so the user updates them together: a version before 0.3.0 does not know the new apps and reports
`ledger_corrupt` once something is installed into one of them.
