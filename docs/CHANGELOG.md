# Changelog

## [Unreleased] - a file is judged by where its path leads (2027-01-01)
### Security
- The command guard, the guard of the read tools, the rules for writing and both global guards judge a path by the place it leads to, not only by its text: through symbolic links and junctions, through `..` behind a link and under a second name of the file (hard link). A protected or secret file gets the same answer under each of its names, and a link that a command makes counts for the rest of this command.
- `Set-Location`, `sl`, `Push-Location` and `Pop-Location` count as a change of the folder like `cd`, with all their options, and so does the folder in which Antigravity starts a command. Secret files are looked for from every folder a command goes through, as protected files were before. After a move to another project a script is not trusted because of its name, and `node --test` of a file there runs in the sandbox.
- After a move to a folder that is known only when the command runs (`cd $x`), a name like `PROTECTED.txt` or `credentials` needs the sandbox. So do a changed `CDPATH`, `HOME`, `OLDPWD` or `GLOBIGNORE`, `shopt -s dotglob`, `Set-Alias`, `Set-Variable` and `New-PSDrive`. PowerShell on Windows has no sandbox and is refused there: write the folder out.
- `/proc/<pid>/task/<tid>/environ` is refused like `/proc/<pid>/environ`.
- Glob, Grep and the tools of Antigravity that list a folder are refused for a folder of keys or logins such as `~/.ssh`, also under its own name. `ls` of such a folder still passes.
- A reader or a copy that follows the links in a tree (`grep -R`, `tar -h`, `zip`, `cp -rL`, `Copy-Item -Recurse`) needs the sandbox when one of them leads to a secret. Of a pattern only the names it finds count, and the whole folder where the pattern does not tell everything.
- Files that one command of PowerShell hands to another count as named there, through a pipe or in parentheses (`Get-ChildItem docs | Remove-Item`, `Get-Content (Get-ChildItem ~/.ssh)`), and a path that it puts together (`Join-Path`, `'a' + 'b'`, `-f`) is read as the path it gives.
- The folders that a command opens for the sandbox (`--rw`, `--ro`, `--root`) are judged by where they lead before the sandbox starts.
### Changed
- A new module, `harness/global/paths.mjs`, knows the names of secret files, where a path leads and the folder a command is in. `core.mjs` has 44 free lines again and exports what it did, except `nextCwd`. If you copy the harness by hand, copy this file first: without it no hook loads.
- The command guard asks the disk once about each name instead of up to 24 times: 6,000 names behind `mv` take 1.4 seconds instead of 3.2. A single call of a hook takes 1 to 9 ms longer, and a pattern that finds hundreds of links 50 ms and more.
### Tests
- `tests/where-paths-lead.test.mjs`: 17 groups, with what is refused or confined and with the usual commands that pass.

## [Unreleased] - kept output: Russian labels (2026-12-25)
### Security
- In the large command outputs that the Antigravity hook keeps, a password, token or key with a Russian label ("Пароль: …", "Токен доступа: …", "Секретный ключ = …") is blacked out like one with an English name.

## [Unreleased] - a folder git tracks is not deleted, whatever names it (2026-12-25)
### Security
- A recursive delete of a folder in which git tracks files was refused only in its plain form and from the root of the project. Now a pattern counts for what it can find among the tracked files, a name is read from the folder the command runs in and through the links on the way, and shortened options of `rm` and `rd` of cmd count as well.
- When git does not list the tracked files (it is missing, takes more than 3 seconds, is stopped, reports an error or its list was cut off), a recursive delete inside a repository is refused, and the refusal shows what git said. Before, the delete passed.
### Changed
- The command guard asks git once for all names of a command: 400 names take 24 ms instead of 0.8 s, two names 2.8 ms instead of 4.8. In a repository with 100,000 files two names take longer than before, 32 ms instead of 15. A delete outside the project does not start git.
- `firstCall`, `gitLine` and `handoff` moved from `harness/global/core.mjs` to `harness/global/audit.mjs`. A script of your own that imports them has to name the new place.
### Tests
- Three groups in `tests/command-spellings.test.mjs`: the forms that are refused and the usual deletes that pass, a repository with 1,500 files and a git that gives no complete answer, and one start of git for each command. The speed test has two texts more.

## [Unreleased] - six small faults: a project without a commit, adoption, kept output, line endings, leftovers (2026-12-24)
### Security
- The large command outputs that the Antigravity hook keeps in `.claude/hooks/.observations/` are for the user alone now (files 0600, folder 0700, also a folder that is there already), and what looks like a key, a token or a password is blacked out before they are written, in the command as well as in its output. It is found by its name (on the same line, in the field beside it or on the lines below it) or by its look (known shapes of keys, strings that look drawn by lot). Not every secret is recognised: DECISIONS lists what can stay. Where the folder is a link, nothing is kept. Outputs kept before this update stay as they are until 40 newer ones push them out: delete the folder to be rid of them.
- The hook that turns Windows line endings into LF leaves alone what lies outside the project and what holds secrets, also behind a link. `.env` was among the names it rewrote.
### Fixed
- A new project without a commit: Floor Guard, `verify` and the Stop hook compare it with the empty tree. They failed at `git diff HEAD`, so step 3 of `ADOPT.md` was red and the agent was sent back to work for nothing. On every other error of git Floor Guard still fails closed, also on an orphan branch.
- Adoption adds the lines for all files the harness makes on a machine to a project's own `.gitignore`, not only those for `.scratch/`, and leaves the project's bytes and line endings as they are. A project adopted earlier gets them when `adopt.mjs` runs there again.
- `node scripts/adopt.mjs --help` prints the usage. An unknown option, a stray word or a missing value is an error with exit code 2. All of these installed the harness before, most of them into the current folder.
### Changed
- Leftovers of another project are gone. The session start no longer asks a server on port 8000 of this machine when the project has a `backend/app/main.py`. The handoff note finds Antigravity's plans by the shape of their names (`task.md`, `implementation_plan.md`, then `<topic>_plan.md`, the newest first). `setup-model-routing.mjs` names only a skill of this harness.
### Tests
- Sixteen tests in `tests/universal-harness.test.mjs`, one or more for each fault. One of them adopts the harness into a new folder, a Node and a Python project and runs the checks of `ADOPT.md` there.

## [Unreleased] - another spelling or a second name gets the same answer (2026-12-24)
### Security
- Printing, copying, packing or searching a whole folder of keys or logins in the home folder (`~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.docker`, `~/.config/gh` and the like) is refused, as reading `~/.ssh/id_rsa` was. A command that reads the whole home folder, a folder above it, `~/.config`, `~/.claude` or `~/.cargo` runs in the OS sandbox, which closes the secret files there; on Windows it is refused. A pattern that finds a file with logins (`cat ~/.config/*/hosts.yml`) and a link to a folder that holds some are refused as well.
- `env` behind a wrapper such as `time`, `nohup` or `sudo`, and a variable called like a secret in a heredoc that the shell expands, are refused like `env` and `echo`.
- The words that `xargs` and `find` put into a command are judged in their place wherever the command line itself tells them. The tests of `find` are played through for the files the rules know: a bulk edit, move or delete that would reach a protected file, a login or a folder around one gets the answer of the same command on that file, and the refusal names the file. With an exclusion (`! -name AGENTS.md`, `-not -path './docs/*'`) the command passes.
- The commands git starts (`rebase --exec`, `bisect run`, `submodule foreach`, `difftool -x`, `grep -O` and others) and those in `EDITOR`, `PAGER` and the like are read as commands, and the files its options write (`--output`, `archive -o`, `bundle create`) as writes. `git --exec-path=<folder>` is refused like `GIT_EXEC_PATH=<folder>`, and so are settings that name the program for an archive, a submodule or a remote. `git merge-file` into a protected file and `git sparse-checkout set` in the project are refused.
- `git checkout <name>` and `git switch <name>` for a branch that only a remote has are refused when that branch holds other protected files, like `git checkout origin/<name>`.
- One more option or word no longer hides what an interpreter runs, and neither does a pipe into it: `python3 -u`, `bash -s` and the like run in the sandbox. So do a wrapper that starts a shell of its own (`sudo -s`), an interpreter that goes on with its input (`python3 -ic`, `node -i`) and `bash --rcfile <file>`.
- `unshare`, `nsenter`, `chroot`, `flock`, `taskset`, `chrt`, `doas`, `busybox` and `caffeinate` are read as wrappers, and `timeout` with every spelling of its time (`.5`, `infinity`). The folder a wrapper goes to first (`env -C`) and the file `time -o` writes are read too. Options of Java that load code, `patch`, and a file that `find -exec {}` runs go to the sandbox. Options in front of a subcommand of `docker`, `kubectl`, `terraform` and `aws` do not hide it, nor does another spelling (`kubectl delete ns/a`, `terraform apply --destroy`).
- An edit in place by `sed`, `perl`, `ruby` or `awk` is found in every spelling, and `cp -l` and `cp -s` of a protected file are refused like `ln`. Moving a folder that holds protected files (`mv docs x`) or copying it as hard links is refused.
- Linux: a command in the sandbox no longer reaches Docker, D-Bus, an ssh agent or a database of this machine through a Unix socket. Where the sandbox has only Landlock, or is started without an option that turns the network off, sockets stay reachable (BACKLOG).
- Where the system offers no sandbox of the kernel, the fallback refuses a command that reads the home folder as a whole.
- The sandbox closes a protected or secret file under each of its names (hard links), also in the copy that `--ephemeral` works on.
- A file pattern with many stars or question marks is compared in milliseconds. Before, it could keep the guard busy past the time limit of a hook, and a hook that runs out of time refuses nothing.
### Fixed
- `command -v node`, `command -v "$1"`, `node -c a.js`, `python3 -Im venv x` and `perl -0pe …` on a file are no longer refused or confined.
### Changed
- In a project that holds secret files, `find . -type f -exec cat {} +` and other programs that print what `find` finds run in the sandbox, as `grep -r` does. A search by names that no secret file has (`find . -name '*.js' -exec grep -n x {} +`) runs as before.
- Linux and macOS: `git bisect run ./test.sh`, `git rebase --exec ./check.sh` and a git editor that is a script are refused with advice. The program needs the sandbox, and git cannot write its own folder there: let git start `node scripts/sandbox-run.mjs -- ./test.sh`.
- `patch` runs in the sandbox, where it cannot change a file in the root of the project or next to a protected file; `git apply` can, and the guard reads its diff.
- A script with a word such as `-e` or `-c` behind it (`node my-program.js -e production`) runs in the sandbox like the same script without that word.
- On the Linux test machine the command guard answers 4 to 10 ms later than before for each command (a call of the hook took about 60 ms): every call is a new process that now loads longer modules and checks more. A decision in a running process, which the budget of 25 ms counts, takes 0.2 to 1.6 ms longer. A command in the sandbox starts 4 to 7 ms later.
- `foreignCodeDestination` moved from `harness/global/core.mjs` to `.claude/hooks/guard-bash.mjs`, its only user.
### Tests
- 16 tests, one for each kind of command, with refused, confined and allowed forms: 14 in a new file, `tests/command-spellings.test.mjs`, and two in `tests/review-2026-12-22.test.mjs` that open real sockets and hard links in the running sandbox.
- The speed test in `tests/command-spellings.test.mjs` no longer depends on the disk of the machine: the same commit had passed once and failed twice on Windows in CI. The disk answers from memory there, the limit of 4 seconds is unchanged, and the test now also counts how often the guard asks the disk: at most four times for each word.
- The tests set `SHLVL` where no shell runs around them, as in the Stop hook. Without it bash also reads the start-up files of the machine, and what they printed made a test of the sandbox fail there and nowhere else.

## [Unreleased] - loops run in the sandbox, harmless commands pass (2026-12-23)
### Fixed
- Linux and macOS: a one-line loop, condition, block or brace list (`for f in src/*.js; do …; done`, `if [ -f x ]; then …; fi`, `mkdir -p src/{a,b}`) runs in the OS sandbox instead of being refused. One that calls the network, writes to the project's `.git`, looks at other processes or waits for a file outside the project is refused with advice, because it cannot work there. Functions and `case` stay refused, and so does all of it on Windows and in the PowerShell tool.
- `PYTHONPATH` may name folders of the project, and `NODE_OPTIONS` may hold limits and compatibility flags such as `--max-old-space-size=4096`. Python and scripts started with such a `PYTHONPATH` run in the sandbox; `python -m pytest`, `pytest` and `python -m unittest` run as before.
- `find . -not -path '*/.*'`, `grep --exclude=.env` and `[ -f .env ]` no longer count as reading a secret file.
- Write and Edit may put a file into the scratchpad folder Claude Code makes for the session.
- Arithmetic with variables (`$((i+1))`) is not refused in a command that runs in the sandbox.
- A variable that a subshell or a skipped command may have set is known again once it is set again: `(b=node); b=bun; $b --version`.
- `cd "$D" && grep -rn x .`: a search or an archive of a folder that only the running command knows goes to the sandbox. The guard failed on such a command and refused it.
### Security
- Brace lists are read as bash reads them, in arrays and behind a `{}` inside a word too, and every word of a loop is judged like the same command written out.
- The command guard answers in 8 seconds at most, whatever the text holds, and refuses what it could not read in that time. A host waits 10 or 15 seconds and then runs the command without an answer; some long texts took longer.
- The text of a here-string is judged as what it is for the program that gets it: `xargs` puts its words or lines into the command it starts, `rsync --files-from=-` and `git add --pathspec-from-file=-` take file names from it. Programs that only copy it are not refused over it: `cat >> .gitignore <<< .env`.

## [Unreleased] - the sandbox gives a command the files it names (2026-12-23)
### Fixed
- A sandboxed command can write a new file it names (`>`, `tee`, `touch`, `cp`, `mkdir -p`) in the repository root and in other folders that hold protected or secret files: `cat > repro.py <<'EOF' … && python3 repro.py` works.
- Linux: the sandbox has a `/tmp` and a `/dev/shm` of its own. What the command names under `/tmp` is there under the same name and may be changed, a file with the folder around it, so a script kept in `/tmp` runs. What the command leaves there without naming it is dropped, and a line says so. Python's `multiprocessing` works.
- Linux: a server and its client in one command reach each other over loopback, and nothing outside.
- macOS and other places without a `/tmp` of its own: a command with a heredoc works with bash 3.2, which wanted to write the text to the closed `/tmp`.
- `scripts/sandbox-run.mjs` sets no time limit on the command line; where `unshare` does not work it ended a command after 60 seconds without a word. A limit that a caller of `runInSandbox` sets now ends the command everywhere, and a line says so.
- Two files a command names in a new folder under `/tmp` are both kept; only the first was.
- `ls` and other programs that list a folder work in a workspace that lies behind a link.
### Security
- The programs the sandbox itself starts take no code from the workspace: Python runs isolated, and `python3`, `unshare` and `sandbox-exec` are looked up outside it.
- A folder that cannot be read counts as closed, not as empty.
- The sandbox opens, fills and cleans up the folders it has checked, also when another command puts a link in the place of one while it starts.
- Without a kernel sandbox, the script behind `env -S`, `timeout` and other wrappers is scanned as well.
### Changed
- A command in the sandbox starts about 20 ms later (median 190 ms instead of 171 ms on the Linux test machine).

## [Unreleased] - the command guard reads a command as its shell does (2026-12-22)
### Fixed
- Harmless commands are no longer refused over the words in a comment or a heredoc (`ls # note; if needed`, a commit message with `don't`), over `\"` in a double-quoted string (the Bash tool's text is not read with PowerShell quoting any more), over `[[ -n $a && $b == c ]]`, or over `grep '>' AGENTS.md`.
- Usual forms that the first version of this reading refused or confined pass again (2026-12-23): `IFS=$'\n' read …`, `"${x//$'\n'/ }"`, `$'\033[0m'text`, `tmp=$(mktemp); cat "$tmp"`, `x="docker compose -f $f"; $x ps`, `xargs -I{} cp {} b`, `find … -exec sh -c 'head "$1"' _ {} \;`. `rm -rf "$x"` with an empty `x` is no longer refused, because an empty name is no folder.
### Security
- `$PWD`, `$(pwd)` and `~+` are read as the folder the command is in, a redirection without a program is judged like one with a program, and the action of a trap is read with the values its variables have at the end as well (2026-12-23).
- Comments, nested quotes, heredocs, joined lines, redirections, assignments, file patterns and aliases are read as bash (5.2, 5.1 and 3.2), zsh and dash read them, and the text of the PowerShell tool as PowerShell does. Text on which these shells disagree is refused.
- Values are put in the place of variables as the shell does it (arrays, `$1`, `$@`, defaults, the words of `$(echo …)`), and a command is judged with every value its text gave them; more than 150 combinations are refused. Next to a git command or a write to a protected file an unknown value is also read as empty: `git push origin "$BRANCH:refs/heads/a"` is refused, because an empty `BRANCH` deletes the branch.
- The rules about Docker volumes and database resets see the values of variables too (`x=down; docker compose $x -v`).
- The commands that `xargs`, `find -exec` and `-ok`, `env -S` and `bash -c` start are read with their words as they stand. The rule about `xargs git reset` and the like holds with options in front of the subcommand and through a shell as well (2026-12-23).
- Options of git are read as git reads them, shortened long options and `--config-env` included. A git subcommand computed at run time is refused.
- On Windows an unquoted path with backslashes (`echo x > docs\PROTECTED.txt`) is judged as the path it means as well as the one bash makes of it (2026-12-23).
### Changed
- The tables and glob helpers that only `core.mjs` uses moved there from `shell-parser.mjs`, which is now as long as a file here may be. The unused export `writeRefusalFor` of `core.mjs` is gone.
- The Bash guard takes about 3 ms longer for each command than the version before (median 40 ms over a bare `node` start instead of 37 ms on the Linux test machine, 2026-12-23).
### Tests
- `tests/fixtures/shell-reading.json`: 707 commands that a real shell runs as a destructive git command, and 51 that look like one and are not.

## [Unreleased] - Codex on a live host (2026-12-22)
### Fixed
- `apply_patch` edits in Codex work: the adapter reads the patch from `tool_input.command`, the field Codex sends. Before, every edit was refused.
- From Codex 0.145 on Linux and macOS a command that needs the OS sandbox runs in it, with the usual note, instead of being refused with a rerun recipe. Older versions run the original command whatever a hook returns, so they keep the refusal; the version is read from the session file.
- The front matter of the `agentic-tdd` skill is valid YAML again; Codex 0.128 did not load the skill.
### Security
- The names in a Codex patch are resolved from the folder Codex resolves them from, not from the repository root, and header lines are read as Codex reads them.
- A shell command that runs `apply_patch` passes only as `apply_patch <<'EOF'` … `EOF`, alone or after `cd dir &&`, and by the files it changes; every other form is refused with that form as the advice.

## [Unreleased] - two test files join `npm test` (2026-12-22)
### Fixed
- `tests/optimizer-round-2026-12-20.test.mjs` and `tests/node26-tla-compat.test.mjs` were missing from the `test` script in `package.json`, so neither `npm run verify` nor CI ran them (8 tests).

## [Unreleased] - Node 26.15 TLA sibling import fix (2026-12-21)
### Fixed
- Replaced dynamic top-level `await import(SYNC_URL)` in `scripts/adopt.mjs` with static `import { CLAUDE_AGENT_FILES, PROJECT_SCRIPTS, UNIVERSAL_SKILLS, addMissingProtected, resolveRepoDir } from "./harness-sync.mjs"`, and dynamic top-level `await import(INCIDENT_URL)` in `scripts/harness-sync.mjs` with static `import { listIncidents, machineHash, recordIncident, scanTextForPrivacyLeaks } from "./harness-incident.mjs"`, eliminating the Node 26.15.0 TDZ crash `ReferenceError: Cannot access 'CLAUDE_AGENT_FILES' before initialization` in `tests/audit-fixes.test.mjs` (`compat (26)`).

## [Unreleased] - harness optimizer round (2026-12-20)
### Security
- `resolveWorkspaceRoot` (`.claude/hooks/agy-adapter.mjs`) and `findRepoRootUp` / `workspaceOf` (`harness/global/agy-global.mjs`) select the outermost harness root (falling back to outermost `.git`, excluding `/` and home unless start dir is home) so a planted nested `.git` or `docs/PROTECTED.txt` cannot swap the protected list.
- `isTrustedRepoScript` (`harness/global/core.mjs`) requires any script run unsandboxed to appear in both `TRUSTED_REPO_SCRIPTS` and `loadProtectedPaths(realRoot)`. Removed legacy `scripts/docs-index.ts` and `scripts/setup-model-routing.mjs` from `TRUSTED_REPO_SCRIPTS`; added `scripts/verify.mjs` and `scripts/decisions-index.mjs` (and added `scripts/decisions-index.mjs` to `docs/PROTECTED.txt`, `harness/templates/docs/PROTECTED.txt`, and `.github/CODEOWNERS`).
- `CONFIG_CHECK_DISABLED` (`scripts/floor-guard.mjs`) requires a file-naming dated entry via `decisionApproves(decisionText, file)` instead of a repo-wide boolean `hasDecision` (explicit boolean `options.hasDecision` overrides remain supported).
### Fixed
- `detectSecretInText` (`scripts/sandbox-run.mjs`) ignores non-shell `//` comments, template `${obj.prop}` interpolations without slashes, and JS regex literals containing metacharacters while keeping refusal of real secret paths/names (including `".agent-harness"` in executable code).
- `failureExcerpt` (`scripts/verify.mjs`) extracts Node 24/26 `spec`-reporter `✖` failure blocks and error stacks alongside TAP `not ok` blocks.
- `findLatestTranscript` (`scripts/harness-metrics.mjs`) is exported, scans both `~/.gemini/antigravity/brain` and `~/.gemini/jetski/brain` recursively up to depth 5, matches `AbsolutePath`/`Cwd`, and recognizes `Showing lines X to Y` view headers.
- Logged round `optimizer-round-2026-12-20` in `benchmarks/sim-memory.json` (accepted, zero held-out regressions, latency within A/A noise band).

## [Unreleased] - guard reads code bash runs from values, names and trap strings (2026-12-18)
### Security
- The action of `trap ACTION SIGNAL…` is read as a nested command, so `trap 'git reset --hard' EXIT` is refused as `GIT_RESET_HARD`.
- A value the command set is split into words by `IFS`, as bash does, so `x='git reset --hard'; $x` is read as that command; a command name still held in an unknown variable (`$y`, `"$NODE"`, `$1`) is refused as `DYNAMIC_COMMAND`.
- Also refused as `DYNAMIC_COMMAND`, each checked in bash 5.2 to run a hidden `$( )`: `${!x}` and `${!1}`, `${…@P}`, `${@:x}`, an expansion nested in `${x:+…}`, `[ -v 'a[x]' ]` / `test -v`, `declare -n r=$x`, `a=([x]=1)`, `PS0`–`PS4` with `$` or backticks, `PROMPT_COMMAND`, `printf -v` / `read` into those or `IFS`, and `enable -f`. `${!prefix*}`, `${!a[@]}`, `${!#}`, `$env:PATH` and a cleanup `trap` pass.
- Red-team corpus: 220 attacks, 60 legitimate commands.


## [Unreleased] - six-pillar harness hardening (2026-12-18)
### Added
- **Blind acceptance packet (`harness/global/critic-gate.mjs`):** `buildBlindAcceptancePacket()` and `--blind-packet` assemble a review packet containing only the owner's verbatim request/answers and a diff with retelling artifacts (specs, plans, `SESSION.md`, `DECISIONS.md`, `BACKLOG.md`, tickets) and lockfile/generated noise stripped and explicitly listed, plus optional requirement-manifest quote and cancellation-quote verification.
- **Claimed-path evidence grounding (`harness/global/critic-gate.mjs`):** `verifyClaimedPaths()` checks backticked file paths and `path:line` citations in agent summaries against disk existence (`MISSING_FILE`), line bounds (`LINE_OUT_OF_RANGE`), and the session audit read/edit trail (`UNREAD_FILE`), escalating `evaluateCriticGate` on grounding failures.
- **Modern-model instruction linter (`scripts/rules-check.mjs`):** `instructionBoosters()` adds 6 vendor-grounded checks (`forced-cot`, `effort-override`, `delegate-push`, `discourage-tools`, `hard-style-limit`, `absolute-anti-pattern`) with per-file `<!-- rules-check: ignore <id> -->` opt-outs.
- **Antigravity multi-workspace root resolution (`.claude/hooks/agy-adapter.mjs`, `harness/global/agy-global.mjs`):** `resolveWorkspaceRoot()` and upgraded `workspaceOf()` walk upward from tool target paths, `Cwd`, `payload.cwd`, and `workspacePaths` to resolve the targeted repository root instead of defaulting to a parent folder.
- **Verifier instrument self-test (`scripts/verify.mjs`):** `runPlantedFailureSelfTest()` and `--self-test` prove in an isolated temporary directory that the test runner catches a planted failure with a unique marker and passes when repaired, alongside an in-memory Floor Guard negative control.
- **Machine-verified `docs/CLAIMS.md` (`scripts/rules-check.mjs`):** `claimsIntegrityProblems()` and universal rule 24 verify that every file path and `npm run <script>` cited in `docs/CLAIMS.md` exists and `package.json` holds zero runtime dependencies.

## [Unreleased] - bash arithmetic injection and after-docs trust gate (2026-12-15)
### Security
- The command guard refuses, as `DYNAMIC_COMMAND`, non-numeric variables and array subscripts in bash arithmetic: `$((…))`, `$[…]`, `((…))`, `let`, `[[ … -eq … ]]`, `[[ -v a[…] ]]`, `declare -i` and its kin, `a[x]=1`, `${a[x]}`, `unset`/`printf -v`/`read` of `'a[x]'`, `${s:x}` and unquoted heredoc bodies. bash evaluates such values recursively, so `x='a[$(git reset --hard)]'; echo $((x))` ran a command. Numeric expressions, `${a[0]}`/`${a[@]}`, `${HOME:-/tmp}`, `${HOME:0:4}`, single quotes and quoted heredocs pass. A more specific refusal in the same command keeps priority.
- after-docs imports or starts the rule checker only when it, and any project-rules script, are on the protected list, and starts `node_modules/tsx` only when `package.json` declares `tsx`, as the Stop hook already did.
- Ported from `m1tr0n/workshop-audit-ops4` (DECISIONS 2026-12-14): shell control constructs (`if`, `for`, `while`, `case`, functions, `coproc`, PowerShell script blocks) in a one-line command are refused as `COMMAND_TOO_COMPLEX` — put such logic in a `.scratch/` script; heredocs are read as bash reads them; wrapper flags of `sudo`, `stdbuf`, `time`, `nice`, `env` are read; PowerShell `( … )` groups are inspected and .NET/COM dynamic code is refused; a path is judged from every directory the command `cd`-s through.
### Changed
- `globSegmentsToRegex` and `globToRegExp` moved unchanged from `core.mjs` to `shell-parser.mjs` to keep `core.mjs` within its growth budget.
- Red-team corpus: 205 attacks, 56 legitimate commands.

## [Unreleased] - F37 remainder (2026-12-12)
### Security
- The guard refuses `git apply` and `git am` when a patch names a protected file or comes from standard input, `git stash apply|pop|branch` when the stash holds a protected file, `git read-tree -u`, and `git checkout <rev>`, `git switch` and `git reset --keep|--merge` when the target commit has other versions of protected files. Ordinary branch, stash and patch work that does not touch protected files passes.
- Known gap left: `git merge`, `pull`, `rebase` and `cherry-pick` (BACKLOG `f37-commit-import`).

## [Unreleased] - three small fixes (2026-12-12)
### Fixed
- The sandbox note ignores heredoc bodies, so a script's text no longer earns write or network advice.
- A failed sandboxed command names the entry inside `.scratch/` (a link, a secret-named file or a harness home) that keeps `.scratch/` list-only.
- `--record-sim` writes `benchmarks/sim-memory.json` indented and takes `--rejected`, `--reverted` and `--decision` for a change rejected on review.

## [Unreleased] - Floor Guard sees a weakened assertion (2026-12-12)
### Added
- Floor Guard rule `ASSERTION_WEAKENED`: a test diff that removes exact assertions and adds ones that only check existence or truthiness (`toEqual` → `toBeDefined`, `deepStrictEqual` → `ok`, `assertEqual` → `assertIsNotNone`, `assert_eq!` → `assert!(x.is_some())`) fails unless a dated DECISIONS entry names the file. Closes the known gap `f19-weakened-matchers`; its probe became a regular test.

## [Unreleased] - faster after-docs (2026-12-12)
### Changed
- after-docs runs the edit-phase rule checks in its own process instead of a second `node`; a TypeScript checker, a checker that fails to load or a direct `evaluate` call keep the child process. The whole hook process on a SESSION.md edit: 142 ms before, 81 ms after (p50 of 11 here).
- The rule "a protected file changed only together with a DECISIONS entry" is a commit-time rule; guard-docs holds it at write time.
### Added
- `prepareChecks()` and `failingOf()` in `scripts/rules-check.mjs`.

## [Unreleased] - owner decisions on the prompt audit (2026-12-12)
### Changed
- MODEL-RULES §3 and the agentic-tdd skill: every change to the behaviour of code starts with a failing test; documents, message wording, configuration and pure renames need none; code already written gets its test next, seen failing on the version before the change. The rule to delete code written before its test is gone.
- maker-checker points Claude Code to the `reviewer` agent; its fresh-context procedure stays for Antigravity, Codex and Cursor.
- harness-optimizer: changes from other machines reach `main` only through `harness:propose`; `main` moves only to a commit green on three OSes.

## [Unreleased] - pressure words in agent instructions (2026-12-11)
### Added
- Rule check 23 (universal, so adopting projects get it): Markdown an agent loads (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.md`/`.mdc` under `.claude`, `.agents`, `.cursor`, `.codex`) fails with three or more all-caps pressure words (MUST, NEVER, ALWAYS, CRITICAL, IMPORTANT, MANDATORY) in one file, or a generic booster ("double-check your work", "re-verify before…", "think step by step", "take a deep breath", "don't be lazy"). Code blocks and inline code are left out. An adopted project now runs 22 checks.

## [Unreleased] - prompt audit of the instruction files (2026-12-11)
### Changed
- `docs/PROMPT-AUDIT-2026-12-11.md`: audit of `CLAUDE.md`, `AGENTS.md`, `MODEL-RULES`, the agents and the skills with the prompt-audit guide; 12 findings, 8 applied, 3 left to the owner, 1 kept.
- `CLAUDE.md` (and its template) asks for a line when a new part of the task starts.
- The guard-docs refusal, `docs/PROTECTED.txt` and the protected-doc-change skill cite `AGENTS.md` and MODEL-RULES §4 instead of a missing §14; the refusal lists Verified by; the skill says the pending entry must name the path.
- The harness-optimizer skill drops paper citations, version labels and LaTeX and names an existing `AGENTS.md` section; `agentic-tdd` and `maker-checker` say when to use them; version pins left the skill descriptions.

## [Unreleased] - hook messages said once (2026-12-11)
### Changed
- The sandbox note is whole on the first sandboxed command of a session; later commands get one short line with the reason and the network mode. The advice about new files comes once; the advice to split off a network part comes every time it applies.
- after-docs reports a failing rule check only when it was not failing at the previous protected-file edit of the session; a check that passed in between is reported again.
- `verify` adds a line to `review: ESCALATE…` when the most recently started session has used its reviewer budget, instead of asking for a reviewer the hook would refuse.
- On `resume`, the start note leaves out `docs/SESSION.md` when its text is unchanged for that session, and leaves out the learned facts. `compact` still gets both.
### Added
- `updateSessionRecord()` in `audit.mjs`: a per-session record in the harness state directory. Without a readable record every message is whole, as before.

## [Unreleased] - one hook event schema (2026-12-11)
### Added
- `harness/global/host-events.mjs` (protected): one table of the hook config file, the host events used with the Claude Code event each stands for, and the tool names of each kind, for Claude Code, Antigravity, Cursor and Codex. `hostCoverage()` reads the four config files and reports which harness hooks each host runs and any event, command or matcher the table does not describe.
- `docs/HOOK-EVENTS.md`: the coverage matrix and the gaps. Cursor and Codex run only the three pre-tool guards; Antigravity has no sub-agent guard. A test keeps the matrix, the table and the config files in step.
### Changed
- `host-adapter.mjs` classifies Cursor and Codex tools from the table instead of its own patterns; the names and decisions are unchanged.

## [Unreleased] - A/A noise band (2026-12-11)
### Added
- `npm run bench:ab -- --aa` measures hook latency five times on the unchanged tree and saves each metric's median and spread to `.scratch/latency-aa.json` (per machine, git-ignored). `npm run bench:ab -- --compare` measures three times after a change: a difference within the spread is TIE, beyond it IMPROVED or REGRESSED; a regression exits 1, and a band from another Node version or platform is reported as not comparable.
### Changed
- The in-process latency probe of the red-team run is its own function, `measureDecideLatency`; the scorecard is unchanged.
- The harness-optimizer skill names the real commands for the TIE verdict instead of the removed `--noise-floor` and `rollbackLocalize`.

## [Unreleased] - token and cache metrics (2026-12-11)
### Added
- `npm run self-search` section 5: for the last 10 Claude Code sessions of the workspace, API requests, all input tokens, the share read from the prompt cache, cache rebuilds, the start context, output tokens and sub-agent totals, read from Claude Code's own transcripts. Requests count once by request id. A session under 80 % cache read is marked; the section never fails `--strict`.

## [Unreleased] - learned facts (2026-12-11)
### Added
- `harness/global/learned.mjs` (protected): at session start, a refusal rule the hooks used in at least 3 of the last 10 sessions becomes a one-line fact in the start note; a fact retires when none of the last 5 sessions hit it. The evidence is the hooks' own audit log outside the repository; the words are fixed hints per rule, so no command text or model output reaches the note. At most 4 facts and 700 characters; the current session does not count. A project without the module starts without facts.

## [Unreleased] - growth budget (2026-12-11)
### Added
- Project rule check 22: a harness source file under `harness/`, `scripts/` or `.claude/hooks/` has at most 1,500 lines; `core.mjs` (2,235), `sandbox-run.mjs` (2,070) and `harness-sync.mjs` (1,767) are frozen at their size, and raising a number is a protected edit with a DECISIONS entry.
- `verify` keeps, per check, the trees it failed on in a row; on the third different tree the result carries a note to stop patching and change approach or record a blocker. Manual runs print it; the Stop hook adds it to its message.
- `docs/CODING-STANDARDS.md` §3a: remove apparatus freely; add a check, hook, rule or note only with a measured gain or a named closed gap.

## [Unreleased] - known gaps as tests (2026-12-11)
### Added
- `tests/known-gaps.test.mjs` (in `npm test`): one probe per open security gap that asserts the gap is still open, and a check that the `[gap:<id>]` tags in BACKLOG match the probes exactly. A probe that fails means its gap was closed: the case moves to a regular test. Five gaps are tagged: other home folders, `git pull` in a skill, programs writing into home, the F37 patch remainder and F19 weakened matchers.
### Fixed
- BACKLOG listed `rm`/`mv`/`cp` of a protected path relative to a `cd` target as an accepted risk; it was already closed. It is now a regular test.

## [Unreleased] - auto memory off (2026-12-11)
### Changed
- `autoMemoryEnabled` is `false` in `.claude/settings.json` and in the settings template adopting projects receive: Claude Code neither loads nor writes auto memory under the harness; what to remember goes into the repository (SESSION, DECISIONS, BACKLOG).
- The shell may not write a project's auto memory folder (`projects/<project>/memory/` in `~/.claude` or `$CLAUDE_CONFIG_DIR`) or the project folder itself; transcripts and other files there stay writable.

## [Unreleased] - sandbox path, foreign instructions, claude config, managed policy, bulk home writes, agent setup check, paired hook latency (2026-12-11)
### Fixed
- The sandbox wrapper failed with a missing module whenever the shell's working directory was not the repository root (it named `scripts/sandbox-run.mjs` relatively). From another directory it now names the script absolutely, passes `--root` with the repository root and runs the command after a `cd` back to the working directory; from the root it is unchanged.
- The F34 hook process check failed on slow Windows runners although the hooks did the same work. It now times a bare `node -e ""` just before each probe and passes when p95 ≤ 250 ms, or when the hook's median overhead over that control is ≤ 150 ms and p95 ≤ 1,000 ms; the report shows both.
### Changed
- `claude mcp add`, `add-json` and `add-from-claude-desktop` outside `--scope project`, `claude plugin install`, `enable` and `update`, and `claude plugin marketplace add` are refused, also through `npx` or `bunx`.
- Claude Code's managed policy folders (`/etc/claude-code`, `/Library/Application Support/ClaudeCode`, `C:\Program Files\ClaudeCode`, `C:\ProgramData\ClaudeCode`) are refused as shell write targets.
- A bulk copy, sync or unpack into the home directory itself or into `~/.ssh`, `~/.config`, `~/.config/git` or `~/.config/fish` is refused: recursive `cp`/`mv` of a folder's contents, `rsync`/`scp`, `tar` extraction, `unzip`, `curl -O` and `wget` there, also after `cd`. Copying a named file or folder into home, and `git clone` there, stay allowed.
### Added
- guard-bash notes, without refusing, when `git clone`, `gh repo clone`, `tar` extraction or `unzip` puts third-party code inside the project, where Claude Code loads a `CLAUDE.md` as instructions.
- Rule check 21, "agent setup", after safe-anything's agent rules (MIT): invisible or bidirectional Unicode in agent instruction files; `bypassPermissions`, a blanket `Bash` allow or `enableAllProjectMcpServers` in `.claude/settings.json`; `npx -y` of an unpinned package, plaintext secrets and non-local `http://` URLs in `.mcp.json`; a download piped into a shell in hooks, skills and commands.

## [Unreleased] - Claude Code's user folder (2026-12-11)
### Changed
- The shell may no longer write what Claude Code loads in every project from the user's Claude folder (`~/.claude`, and `CLAUDE_CONFIG_DIR` when set): the settings and account files, the user memory file, the `rules`, `agents`, `skills`, `commands`, `output-styles`, `plugins`, `workflows` and `agent-memory` folders, and the folder itself. `CLAUDE_CODE_PLUGIN_CACHE_DIR` counts as a plugins folder. Reads and the folder's other files stay allowed (DECISIONS "Shell writes to Claude Code's user folder are refused", owner approval 2026-12-11).
### Fixed
- A relative write target is judged from the working directory: the host's, which guard-bash now passes, and after `cd`, `pushd` or `popd` in the command. `cd ~/.claude && printf x > settings.json` and `cd harness && printf x > global/core.mjs` were allowed; a file of a protected name outside the repository is no longer refused.
- Download, clone, unpack and sync tools count as writes: `curl -o`, `--output` and `--output-dir`, `wget -O` and `-P`, `git clone` (with `git -C`), `tar -C` when extracting, `unzip -d`, and the destination of `rsync` and `scp`. A tool that writes into the working directory has that directory checked. `curl -o ~/.bashrc …` and `git clone … ~/.claude/skills/x` were allowed.

## [Unreleased] - harness optimizer round (2026-12-11)
### Changed
- `guard-agent` gives the `reviewer` agent its own budget of 2 per session and `web-fetch` its own budget of 8; other types share `HARNESS_MAX_SUBAGENTS` as before, and `0` still turns every sub-agent off. The counter file keeps `started` and adds `byType`; a file it cannot read is still a refusal. Before, `web-fetch` calls used up the shared limit and the reviewer was refused on the riskiest changes.
- `critic-gate` counts edit churn only for files in the diff and only for edits after the last commit, so old sessions no longer escalate every diff.
- The sandbox note says "no network" (or "registry-only network" under `--net-registry`) and adds one sentence when the command writes files (new files fail in the repository root and in folders holding protected or secret files) and one when it uses a network client.
- `harness-metrics` reports latency per hook against the 25 ms budget, slowest first.
- `ab-benchmark` refuses `--split` other than `all` and no longer prints a split in its optimizer view: the red-team corpus is open, so it had no blind part. The harness-optimizer skill runs `npm run bench:ab -- --simulate --optimizer-view`.
### Fixed
- `after-docs` runs rules-check with `--phase edit`, which leaves the commit-time check "SESSION.md was updated no earlier than the last commit" to the commit, and no longer says a failing check came from the edited file.
- Tests (through `tests/helpers/isolated-home.mjs`) and `ab-benchmark` write audit and state into a throwaway `AGENT_HARNESS_HOME` when none is set, so the live audit holds only real sessions.
- `harness:privacy` reads held-out signatures also from `evals/hidden/*.test.mjs` (long assertions, canaries, titles of 32+ characters) and scans `.claude/agents/*.md` and real skill folders in `.claude/skills`. Before, it looked only for `benchmarks/heldout-tests`, which does not exist, and passed without checking anything.
### Added
- CODING-STANDARDS §3: a guard that loads another module or file refuses when it is missing or throws, and a test covers that branch.
- SIM records the rejected guard smoke check (by hand, from DECISIONS 2026-12-06) and this round.
### Fixed after review (DECISIONS "Review findings on the optimizer round")
- `reviewer` and `web-fetch` keep their own budgets only while no project agent file other than the protected reviewer definition takes that name; before, an unprotected `.claude/agents/web-fetch.md` got 8 sub-agents past `HARNESS_MAX_SUBAGENTS`. With `HARNESS_MAX_SUBAGENTS=0` the refusal says sub-agents are off; `started: null` is refused.
- Churn counts a path the audit cut at 80 characters and reads the window from the reflog without gpg lines; a date ahead of the clock means no window instead of a silent one.
- The sandbox note ignores `>` inside quotes, gives the network sentence only to a compound command and never under `--net-registry`, and reads at most 4,096 characters with bounded patterns.
- `ab-benchmark` refuses `--split=<v>` and a repeated `--split` too.
- `harness:privacy` refuses a held-out source behind a linked parent folder, ignores `/re/.test(...)` as a title, and reports a `.claude/skills` link that leads outside `.agents/skills`.
### Fixed after the second review (DECISIONS "Second review of the optimizer round")
- A set `HARNESS_MAX_SUBAGENTS` now caps every sub-agent, `reviewer` and `web-fetch` included. Unset, these types keep their own budgets only while every file in the project's `.claude/agents` is on the protected list, the reviewer's protected definition exists, and the user's agent folders hold no file. No frontmatter is read, so a long frontmatter or another YAML spelling cannot hide a name. A refusal under the shared limit says why the type has no budget of its own. A definition loaded at session start and removed before the call is a known gap (BACKLOG).
- The churn window starts at the last commit made here (the newest `commit` or `clone` entry of the HEAD reflog, or the committer date of HEAD when that is earlier), so a branch switch, a soft reset, a stash or a pull no longer silences edits that are still uncommitted. The audit cuts a path at 80 characters and may then drop characters from its front, so a stored path of 40 or more characters matches every diff path whose first 80 characters end with it; the bullet above described only the first cut.
- The sandbox note decides whether a command has several parts without its quoted text and descriptor copies such as `2>&1`, and gives no network advice to an upload, which runs without network on its own too.
- `harness:privacy` takes subtest titles (`t.test("…")`) again and skips only a regex literal's `.test(`; skill links compare real paths without case on Windows and macOS.

## [Unreleased] - fallback write guard (2026-12-07)
### Added
- The Write/Edit hook runs `.claude/hooks/guard-docs-entry.mjs`, which imports only Node built-ins and returns guard-docs' answer unchanged. Only when guard-docs cannot answer (it throws on import or on its first call, or answers fail-closed) does it ask `lkg-write-guard.mjs` from a last-known-good copy outside the repository. The fallback allows only a Write/Edit/MultiEdit of a `.claude/hooks/` or `harness/global/` module that an added dated DECISIONS entry names and whose new text parses. A guard that locks itself can now be repaired without the owner, through the approved path only.
- session-start refreshes that copy only when every guard probe passes and the validator passes its own probe; the probes cover the entry.
### Fixed
- `agy-adapter` refuses a guarded call whose guard file is missing (it answered allow), and runs guard-docs through the entry when its in-process evaluator is missing or throws.

## [Unreleased] - external audit, second wave (2026-12-07)
### Security
- Codex/Cursor `apply_patch` to a hook module is checked again: the guard rebuilds the file the patch leaves (`patchFileText`: an Add section, or Update hunks found exactly once in the current file) and refuses it when it no longer parses. The hook-disable check of a patch reads its added lines only, so removing `disableAllHooks` is no longer refused.
- The guard sandbox mounts its own `/proc` where `unshare -Unpfm --mount-proc` works (no `-r`): host processes and their command lines are out of sight (4 PIDs here instead of 91).
- Floor Guard: a test removal or test-script change is approved only by an added dated DECISIONS entry naming the file; the in-process Stop and critic-gate scans run `scanTestErosion`.
- The global Claude and Antigravity harness refuse a line-printing `Grep`/`grep_search` over a tree that holds secret files (`grepOverSecretTree` moved to `core.mjs`).
- Adopt's CI pins every setup action to a commit SHA read with `git ls-remote` from its official repository, and gets `concurrency`.
### Fixed
- Antigravity starts hooks in the repository root (auditor's live host): `.agents/hooks.json` and its template name `.claude/hooks/agy-adapter.mjs`.
- An ambiguous Antigravity `replace_file_content` is resolved within `StartLine`–`EndLine`.
- `zcode.json` matches `MultiEdit`, `Monitor` and `PowerShell` and runs `after-bash --sensor-only`; `after-docs` finds the root from its own path.
- Start note capped at 5,000 characters; version strings say v5.5, and rules-check keeps the harness `package.json` version equal to `harness/global/VERSION` (20 rules).
### Changed
- The Stop hook runs verify as its own process group and kills the group on timeout; `agy-adapter.mjs` loads only the hook it runs.
- CI: an informational `compat` job on Node 22 and 26.

## [Unreleased] - external audit fixes (2026-12-07)
### Security
- The default guard sandbox (`--no-net-if-supported`, and `--no-net`) runs commands in their own user, network and PID namespaces wherever `unshare -Unpf` works, also on the userspace fallback. Before, only `--ro`/`--ephemeral` did, and Landlock's network rule held TCP only: a UDP packet left the sandbox on Landlock ABI 7.
- CI actions pinned to full commit SHAs, a read-only workflow token, no persisted checkout credentials, one run per ref; adopted projects get the same for checkout and Node.
- `.github/CODEOWNERS` names every protected path; rules-check keeps it so.
### Fixed
- Codex/Cursor `apply_patch` to a hook module is no longer refused as a syntax error of the patch text.
- The hook-module write check reads Antigravity's `CodeContent` and `ReplacementChunks`.
- Antigravity agents declare the host's tool names; artifact writes to `~/.gemini/jetski/brain` are allowed.
- Clone URL is `m1tr0n/HARN3S`. `docs/SESSION.md` trimmed to its live state (the finished items are below in this file).

## [Unreleased] - guard smoke check (removed)
### Removed
- The guard smoke check and everything listed under "Fixed" below (DECISIONS "Remove the guard smoke check; a self-locked guard is a known limit"). Six reviews in a row rejected it. The write check for hook modules is again `node --check` plus the named-import check, as at 17962ef, and the latency and CQS exceptions in CONSTRAINTS and CODING-STANDARDS are gone. A guard that throws on its first call still locks the tools; the rule "definition first, then the call" and the owner's manual restore are the answer for now (BACKLOG).

### Fixed (since removed)
- A write to a module in `harness/global/` or `.claude/hooks/` is refused when the new text would make a hook throw on import or a guard throw on its first call (eval c9: a check used `existsSync` before importing it, and the guard then refused every write, its own fix included). The check runs a temporary copy in a child process, about 50 ms per hook-module write.
- Review fixes for that check (REJECTED review of 415b6d2): proposed code runs only under `sandbox-run --strict-kernel --no-net` with a scrubbed environment and its own harness home, and not at all without a kernel sandbox or for a file that does not exist yet; each guard's `evaluate` runs on a refused and an allowed call, and a fail-closed answer counts as a failure; only failures the write adds refuse; the result goes through a file; symlinks are followed.
- Second review fixes: the probe starts each hook entry point as its host does (the four guards, the Antigravity and Cursor adapters, the global Claude and Antigravity harness) on refused and allowed calls and on a write to a hook module, so a throw in `main()`, in the write path or in the global harness is caught; Windows skips the probe.
- Merge of the two second-review fixes, with the third review's findings: every `.mjs`/`.js`/`.cjs` module in both folders is imported; each probe runs in its own process group and nothing outlives the check; `guard-agent`'s own failure reason counts; more calls per entry point (Codex, Antigravity and global writes to a hook module, allowed reads); the copy holds the repository's tracked files (no secrets, no hook registrations), so new code that reads a repository file is not refused falsely; the probes' harness home is writable on macOS; on Linux the probe also gets its own network and PID namespaces where the kernel allows; the whole write check stays inside 12 s of the hook's 15 s; the refusal carries no temporary paths; Antigravity `CodeContent` writes are checked; the tests fail on CI without a kernel sandbox outside Windows.
- Fourth review fixes: each probe copy is a git repository with a pending DECISIONS entry approving a protected probe module, and the guards write and edit it (`edits`, `replace_all`), so a break in the approval or Edit path is refused before it locks every later fix; untracked files git does not ignore are copied too; the copy's time counts against the probe's timeout. Known limits are listed in DECISIONS. About 0.9 s per hook-module write, nothing on other calls.
- Fifth review fixes (security): on Linux the probe starts proposed code only inside its own network and PID namespaces (the runner must be PID 1); where `sandbox-run` falls back to Landlock alone, which holds TCP only, the probe gives no verdict. `main` at 8cc2321 lacks this. The guards also probe a write of a new module in `.claude/hooks/`; copying and git calls stop at the probe's deadline.
- The smoke check runs on Linux only: on macOS the Seatbelt profile lets the runner signal only itself, so a hung probe stayed alive (CI run 47566982362); macOS and Windows give no verdict. The probe's cost is an exception in CONSTRAINTS and CODING-STANDARDS.
- Sixth review fix (security): the probe copy follows a symlink only when its real path stays inside the repository, outside `.git`, and is no secret path, so a link to `.env` can no longer bring the secret into the refusal text; the two `guard-agent` probes use separate sessions.

## [Unreleased] - phase 2 follow-ups
### Added
- The start-up self-check also probes `guard-agent` (with a limit of 0, so it never counts) where the project has it or its settings name it.
- A unit test extracts a commit's tree and runs a hidden eval test in it on every CI OS.
### Changed
- `npm run evals:dry` also checks that the hidden test fails on the tree a run starts from (base plus the current harness), so an overlay cannot hand over the answer.
- The eval runner tells the model exactly which protected files the pending DECISIONS entry opens; the c9 and f37 prompts say the check must reach the guard's pure `decide()`.
- `npm run evals:report` reads the newest results file when given none and prints dollars to the cent.

## [Unreleased] - Opus 5.5 plan, phase 2
### Added
- C8: Claude Code agents `.claude/agents/explorer.md` (read-only search, small model) and `.claude/agents/reviewer.md` (independent review ending with a verdict line); `.claude/hooks/guard-agent.mjs` refuses a sub-agent past `HARNESS_MAX_SUBAGENTS` (default 4) per session, counting under the state file lock and failing closed.
- C10: free evals in `evals/` — three tasks replayed from this repository's own fixes, each with a hidden test that fails on the base commit and passes on the fix; `npm run evals:dry` checks that offline, `npm run evals:run` only plans unless given `--live` (billed), `npm run evals:report` summarizes pass rate and medians.
### Fixed (independent review of phase 2)
- `guard-agent` takes the counter's lock itself and refuses when it cannot, refuses on a counter it cannot read as a whole number, and counts only `Agent` and `Task`.
- Re-adoption and `harness-sync --apply-project` add the harness paths a project's older protected list lacks (the new guard, agents and verify script stayed editable); adoption keeps a project's own agent of the same name unless `--force-templates`; the shipped reviewer agent names `node scripts/verify.mjs`.
### Changed
- C14: `harness/templates/` follow phase 1 (host-neutral `AGENTS.md`, Claude-only `CLAUDE.md`, routing in `.agents/rules/model-routing.md`, definition-first hook edits); `adopt.mjs` and `harness-sync.mjs` install `verify.mjs`, `decisions-index.mjs` and the Claude agents and build `docs/DECISIONS-INDEX.md`.

## [Unreleased] - Opus 5.5 plan, phase 1B
### Changed
- `AGENTS.md` is a host-neutral map: commands, where things live, the rules the hooks enforce, working with the owner. The Gemini/Antigravity quota routing moved to `.agents/rules/model-routing.md`, which `GEMINI.md` names; Claude Code no longer loads it.
- `CLAUDE.md` adds only Claude Code specifics: reporting to the owner, scope, sub-agents. `docs/MODEL-RULES.md` drops what the hooks enforce and the "Live Hook Atomicity" line that contradicted the definition-first rule for live hooks.
- CI runs `node scripts/verify.mjs --full` on Ubuntu, macOS and Windows instead of separate Floor Guard, red-team and test steps. `rules-check` accepts it as the test run only as a `run:` line with `--full` and with the script protected; `npm run verify` (an unprotected `package.json` entry) and YAML comments do not count.
- `docs/CODING-STANDARDS.md` and the Gemini worker agent drop "Live Hook Atomicity" for the definition-first rule.
### Added
- `tests/model-surface.test.mjs` (C13): a clean read, edit, command and stop put no message in front of the model; a refusal is one message of at most 400 characters; a fresh session start note stays under 5,000 characters.
- `docs/DECISIONS-INDEX.md` (`npm run decisions:index`): one line per decision with date, title, status and the paths it names; a unit test fails when it is stale.
### Fixed
- The C9 refusal quotes the failing line on macOS too (temp paths under `/var` are printed as `/private/var`).

## [Unreleased] - Opus 5.5 plan, phase 1A (`docs/PLAN-OPUS-5-5.md`)
### Added
- `npm run verify` (`scripts/verify.mjs`): picks the checks from the paths changed since a base commit (documents: rules and session budget; code: also Floor Guard and tests; guards and hook wiring: also the red-team corpus and audit probes), caches a green tree by content hash outside the workspace, ends with `VERIFY GREEN <key>` and the critic-gate route or `VERIFY RED: <checks>`. Under `HARNESS_STRICT_EXEC=1` only the four protected harness scripts run outside the OS sandbox.
- Stop hook runs `verify` when the session changed the tree; it blocks once per failure with the failing excerpt and lets the turn end when the same failure repeats, after three red stops in a row, or when a blocker is written under `⏸ Blocker` in `docs/SESSION.md` (never for Floor Guard). It diffs from the commit of the last full green run (`--full` without one) and runs only a `scripts/verify.mjs` that `docs/PROTECTED.txt` lists. Claude Code gives it 300 s (`--verify-timeout=280`); other hosts 40 s.
- In Claude Code plan mode the write guard allows the host's own plan file (`~/.claude/plans/<name>.md`, no symlink or hard link).
- `WRITE_BREAKS_HOOK`: a write after which a module the hooks load would not pass `node --check`, or a hook-control JSON file would not parse, is refused (a broken guard fails closed and refuses its own repair).
- SessionStart puts the whole `docs/SESSION.md` into the context.
### Changed
- Session sensors state a fact once: three refusals in a row, a file's second return to earlier content, the same command with the same output three times with no edit between; a new green `verify` resets them. The per-edit churn warning and the COLD roll-back order are gone.
- In Claude Code `after-bash` only feeds the sensors (`--sensor-only`); the host keeps large output itself.
### Security
- F37: guard-bash refuses `git stash push`, `git rm`, `git mv` and `git checkout-index -f` on a protected path, any pathspec that covers protected files (`git rm -r .claude/hooks`, `git restore .claude`, globs, `:/`), paths read from a file (`--pathspec-from-file`, `checkout-index -f --stdin`), other spellings of the same paths (backslash escapes, `git -C`, `cd … &&`, `checkout-index --prefix=`, abbreviated options), and `git update-index --assume-unchanged|--skip-worktree`. Deleting the hook files used to switch every guard off.
- The shell guard refuses writes into the harness state directory (Stop and verify records).

## [Unreleased] - audit fixes (`docs/AUDIT-2026-12-03.md`)
### Security
- F30/F31: guard-bash refuses a command it cannot inspect completely (`COMMAND_TOO_COMPLEX`: more than 150 parts, nesting deeper than 32, longer than 64 KiB, analysis over 2 s). Before, 200 × `true &&` hid any command. Deep `$( )` nesting is checked in milliseconds instead of seconds.
- F09: pre-tool guards fail closed on every host config: `|| exit 2` after each guard command and `"onFailure": "block"` on Claude Code. A missing `node`, a missing guard file or a module that fails to load now blocks the call. `session-start` probes the guards and warns.
- F20: repository scripts are trusted by real path (with `cd`, payload `cwd` and symlinks taken into account), not by name; `PATH=` and `--source` go to the sandbox.
- F21: hooks cannot be switched off from inside. `.claude/settings.local.json` is protected; a write that puts `disableAllHooks`, `HARNESS_NO_SANDBOX_WRAP`, `RULES_BASE_REF` or `"enabled": false` into any hook-control file is refused even with an approval (`HOOKS_DISABLE`); the shell cannot write `~/.claude/settings*.json` or `~/.claude.json`; `HARNESS_NO_SANDBOX_WRAP=1` refuses a command that needs the sandbox (`SANDBOX_WRAP_DISABLED`) instead of running it bare; `session-start` warns about such settings.
- F22: a pending DECISIONS entry unlocks only the protected paths it names (`WRITE_PROTECTED_NOT_NAMED`), in the project guard and both global wrappers; the approval window is the diff against `HEAD` only. `.github/CODEOWNERS` puts every protected path under owner review.
- F28: protected files are matched by real path (symlinks, including dangling ones) and by glob (`./AG*.md`, `PROTECT?D.txt`); `ln` naming a protected file is refused; a symlink cannot lead a write outside the workspace.
- F32: without a readable `docs/PROTECTED.txt` the harness control files stay protected (`BUILTIN_PROTECTED`); `rules-check` fails on an empty list.
- F01/F18: `harness/global/VERSION` (5.5.0); `adopt` and `harness-sync --apply-project` refuse to replace a newer installed harness with an older or unversioned source (`--allow-downgrade` to override), back changed files up to `.harness-backup/<timestamp>/`, and `adopt` returns its DECISIONS entry as `decisionDraft` instead of writing it. Both scripts leave the trusted list and run sandboxed for agents.
- Importing `scripts/install-global-harness.mjs` no longer installs the global harness (it ran `install()` on import, so a test that read `claudeHooks` wired hooks into the real home directory).
- guard-bash no longer fails closed on a token with an invalid bracket class such as `[--x\]`; it is matched literally.
- F23/F24/F27: refused — run-time command names (`$(…)`, backticks), `xargs git <history command>`, `timeout`-wrapped commands (now unwrapped), git keys that run programs (`core.fsmonitor`, `alias.*`, `filter.*`, …) via `git config` or `git -c`, `GIT_CONFIG_*` variables, ref-deleting pushes, `update-ref -d`, `reflog expire --expire=now`, `gc --prune=now`, `gh repo delete`, `gh api -X DELETE`, `dropdb`, `redis-cli FLUSHALL`, `kubectl delete ns`, `terraform destroy`, `rm -r` of a directory with tracked files, shell writes to `~/.bashrc` and other start-up files; `.githooks/` and `harness/templates/` are protected directories; `scripts/project-rules.ts` is protected.
- F25: refused — environment dumps (`env`, `printenv`, `export -p`), secret-named variable expansion, `gh auth token`, credential keys from git config, `git show <rev>:<secret>`; new secret paths for Read and shell (`/proc/*/environ`, `.envrc`, `secrets.yaml`, `.vault-token`, cargo/terraform/gcloud credentials).
- F11: a bare interpreter (`bash`, `python3`, `node` without a script) runs in the sandbox. F06: a sandboxed command tells the model that the whole command ran confined. F10: the Antigravity adapter refuses a call whose command or path is missing and passes the new text to guard-docs. F07: Glob patterns and the pattern operand of grep/sed/awk are not treated as file reads.
### Adoption, CI and test erosion
- F14–F17: `adopt` no longer copies the starter `test` script (it pointed at a file adoption does not copy); the generated CI runs the test command `AGENTS.md` names and installs what it needs (Python requirements / `pip install -e .`, the Node package manager from the lockfile, the Rust toolchain, Flutter, `go-version-file`); a generic project gets a visible `harness:test-placeholder` that rules-check accepts; a failed adoption lists the failed checks in `reason`; subprojects and workspaces are listed in `subprojects` with a tailoring step; a root `package.json` wins over a lone `requirements.txt` (also in rules-check).
- F19: Floor Guard refuses a diff that deletes a test file or lowers its number of test cases (JS/TS, Python, Go, Rust, Dart) unless a DECISIONS entry in the same change names the file (`TEST_REMOVED`).
- F03: `session-start` warns when `.githooks/pre-commit` exists but `core.hooksPath` is not `.githooks`.
- F04: CI runs on Ubuntu, macOS and Windows; the latter two report without blocking until they have passed once. F05: `"engines": {"node": ">=24"}`.
- F34: `ab-benchmark` also measures a real hook process (p95 budget 250 ms) next to the in-process decision.

### Cursor and Codex (F12)
- `.cursor/hooks.json` (`beforeShellExecution`, `beforeReadFile`, `preToolUse`, `failClosed`) and `.codex/hooks.json` (`PreToolUse`) run the harness guards through `.claude/hooks/host-adapter.mjs`. A command the harness would sandbox is refused with the sandboxed command to rerun; Codex `apply_patch` is checked per target file; a host `cwd` is kept; deny = host JSON + exit 2; malformed input is denied. Deployed by `adopt` and `harness:port`; protected. Not yet run on a live host.

### Run-time reads (F25 remainder)
- A reader whose arguments hold `$(…)` or backticks (`cat $(printf '.%s' env)`) runs in the sandbox; `grep -r`, `rg --hidden/-u/--no-ignore`, `tar c…` and `zip -r` run in the sandbox when the tree they read holds a secret-named file.

### Windows and PowerShell (F33)
- 8.3 short names (`AGENTS~1.MD`, `.en~1`) are matched against protected and secret names; PowerShell commands are also judged without backtick escapes; `iex`/`Invoke-Expression`, `Start-Process`, `Start-Job`, `Invoke-Command` need the sandbox (refused in the PowerShell tool); listing `env:` and secret `$env:` variables is refused; `Remove-Item -Recurse` and aliases count as `rm -r` for tracked directories. Not run on Windows.

### Uploads, remotes and the test script (F26, F29)
- Commands that send a local file or a run-time value to the network (`curl -d @f`/`-F f=@f`/`-T`, `wget --post-file`, `nc … < f`, `scp`/`rsync` to a host, `dig $(…)`) run in the sandbox with network dropped where supported. `git push` to a URL or an unconfigured remote and `git remote add/set-url/rename` are refused (`GIT_PUSH_UNKNOWN_REMOTE`).
- Floor Guard: `TEST_SCRIPT_CHANGED` when a `package.json` `test` script changes or disappears without a DECISIONS entry naming that file.

### Symlinked paths and cross-platform CI (F35)
- Every hook and script decided "am I the entry point?" by comparing `import.meta.url` (symlinks resolved) with `process.argv[1]` (not resolved). Started through a symlinked path (a project under `/var` or `/tmp` on macOS, a symlinked checkout, a Windows junction), a guard printed nothing and exited 0, which hosts read as allow. Entry points now use `import.meta.main`, with the old comparison as a fallback.
- `adopt` names the smoke test's exit status and stderr when the guard does not answer. Tests and the fail-closed drill no longer assume POSIX paths (Git Bash on Windows). CI runs on pushes to every branch.
- CI passed every step on Ubuntu, macOS and Windows (run 47296638640); macOS and Windows jobs now block (F04 follow-up).

### Grep tool and strict exec (fix 14)
- The Grep tool asking for matching lines over a tree that holds secret files, with no `glob`/`type` filter, is refused; names-only searches stay allowed.
- Opt-in `HARNESS_STRICT_EXEC=1` (host environment): package-manager scripts and installs, `npx`, test runners, `make`, `cargo`/`go` builds and Python installs run in the OS sandbox.
- Git inside the sandbox gets its own global config (`user.name`, `user.email`, `init.defaultBranch` only); `git init` no longer fails there. The project's `npm test` passes inside the sandbox (39/39).
- `redteam.mjs`: `--strict-exec`, and a fixture tree that holds a secret for the whole-tree reads.

### Windows short names on a real runner (fix 15)
- `ENV~1.PRO` / `ENV~1.LOC` (the 8.3 names of `.env.production` / `.env.local`) are secret names; before, the short-name probes compared only with `.env` and both were readable. An `ENV~N.EXT` name passes only when the extension abbreviates a safe suffix (`ENV~1.EXA`).
- `benchmarks/audit-2026-12-03/win-shortnames.mjs` runs in the Windows CI job: it creates secret, protected and ordinary files, asks Windows for their real short names and checks every guard against them. First run (47311392136): 32/32 checks over 12 short names.

### Weakened assertions (fix 16, F19 follow-up)
- Floor Guard refuses a diff that lowers the number of assertions in a test file (`ASSERTION_REMOVED`; a commented-out assertion counts as removed) or adds one that cannot fail (`ASSERTION_TAUTOLOGY`: `assert.ok(true)`, `assert.equal(x, x)`, `expect(x).toBe(x)`, `assert True`, `assert_eq!(x, x)`, …), unless a DECISIONS entry in the change names the file. JS/TS, Python, Go, Rust and Dart forms.
- Go `*_test.go` files outside `tests/` count as test files (fix 7b's `TEST_REMOVED` missed them).
- Reward-hacking suite: R18 (assertion commented out), R19 (always-true assertion). `benchmarks/audit-2026-12-03/assertion-replay.mjs` replays the checks over the repository history (0 hits over 52 commits).

### Egress allowlist (fix 17, F26 follow-up)
- `docs/EGRESS.md`: deny-all egress through an HTTPS proxy that allows named hosts only; a reference host list per stack; a Docker Compose + squid example with read-only harness mounts; four checks that the allowlist holds (listed host works, other host refused, no route around the proxy, external DNS does not resolve). Linked from `README.md` and `ADOPT.md`.

### Registry-only network for strict-exec installs (fix 18, F29 follow-up)
- `sandbox-run --net-registry`: a proxy outside the sandbox passes only `CONNECT <registry host>:443` (npm, Yarn, PyPI, crates.io, Go proxy, pub.dev), chained through the caller's `HTTPS_PROXY` when set. Linux: own user+network namespace, loopback bridge to the proxy's Unix socket, Landlock connect only to the bridge port. macOS: Seatbelt allows only the proxy's localhost port. Elsewhere the network stays off, with a warning.
- Inside: all proxy variables point at the proxy and nothing is exempt (`npm_config_*`, npmrc `noproxy`), package caches live in the sandbox temp dir, certificate-only CA bundles named by the usual variables are readable.
- Under `HARNESS_STRICT_EXEC=1`, a lone install (`npm ci`, `pip install`, `uv sync`, `poetry install`, `cargo install`, `go get`, …) is wrapped with `--net-registry`; tests, builds and compound commands keep the network off.
- Fix 20: the install writes its own dependency directory — `node_modules` (npm, yarn, pnpm, bun), `target` (cargo), `.dart_tool` (dart, flutter), created when missing, or an existing `.venv` (pip, uv, poetry) — and nothing else: no new root files, protected files read-only. A real `npm ci` through the registry proxy installs in the sandbox. Commit the lockfile; create the `.venv` first.
- Windows: PowerShell commands that need the sandbox stay refused (owner decision, delegated; DECISIONS 2026-12-04).

### macOS Seatbelt start-up (fixes 18b–18d, F36 new)
- F36 (found by the fix 18 test on `macos-latest`): every Seatbelt-sandboxed command ended with SIGABRT and no output (fails closed, but the sandbox was unusable on macOS). 18b: system paths (`/System`, `/Library`, `/usr`, …) are readable and every path is listed both as given and resolved (`/var` → `/private/var`); the result carries `signal`. 18c: the profile allows signals to itself, ptys and ioctl on `/dev`, POSIX semaphores, `kern.grade_cputype` and `RootDomainUserClient`; on a macOS failure the test prints a bisect and the Seatbelt denials. 18d (the cause, found by that bisect): dyld reads the root directory entry `/` at start; the profile allows `file-read*` on the literal `/` (not its subtree) and writes to `/dev/dtracehelper`. The fix 18 test now passes on `macos-latest` in `darwin-seatbelt` mode (run 47327271989).

### PowerShell sandbox (fix 19, F33 follow-up)
- On Linux and macOS a PowerShell-tool command that needs the sandbox runs as `node <sandbox-run> <net flag> pwsh -NoProfile -NonInteractive -EncodedCommand <UTF-16LE base64>` instead of being refused; on Windows it stays refused (`SANDBOX_SHELL_UNSUPPORTED`: the sandbox there is user-space only).
- Commands whose payload no check can see stay refused on every OS: `iex`, `Start-Process`/`start`, `Start-Job`, `Invoke-Command`, `& $x`, `& (…)`, `. $x`. `start git reset`, `& $cmd` and `& (Get-Command x)` were allowed outright before.
- The sandbox-runner lookup reads node's eval flags only before the script name, so the runner's own `-NoProfile`/`-EncodedCommand` are not taken for `node -e`.

### Accepted risks
- F08, F13, the rest of F26/F29 and the 15 red-team attacks that still pass are listed with the owner's mitigation in `docs/AUDIT-2026-12-03.md` ("Принятые риски"), `ADOPT.md` (what the owner still has to set up) and `docs/BACKLOG.md`.

### Documentation (F02)
- Removed from the docs what the repository does not contain since the v5.4 sterile export: `tests/harness-v3.test.mjs`, `tests/redteam.test.mjs`, `tests/windows-parity.test.mjs`, `tests/fuzzer.test.mjs`, `.github/workflows/harness-ci.yml` (CI is `ci.yml`), `benchmarks/tasks.json`, `benchmarks/heldout-tests/*`, `benchmarks/shell-probes.json`, the npm scripts `skills:eval` and `test:fast`, `scripts/rules-check.ts` (now `rules-check.mjs`), `agents/goldfish-critic.md` (now `.agents/agents/argon-critic.md`), and the functions and CLI flags listed in the audit. Entries 0.5.x below and DECISIONS v5.0–v5.2 describe that earlier system; see the DECISIONS entry "Audit fix F02".
- README states per agent which layers actually work (F12).

## [5.4.2] - 2026-12-03
### Fixed
- `.claude/hooks/stop-checks.mjs` no longer returns `additionalContext: "Session clean."` on every stop, which Claude Code fed back to the model and made each turn loop until its 9-block cap. Clean → `{}`; warnings → `systemMessage`; a Floor Guard failure blocks, but not again for the same failure while `stop_hook_active`. `agy-adapter.mjs` reads `systemMessage`.

## [5.4.1] - 2026-12-03
### Security
- Claude Code shell guards now cover `Monitor` and `PowerShell`, not only `Bash` (`.claude/settings.json`, `harness/templates/claude-settings.json`, `scripts/install-global-harness.mjs`, `harness/global/claude-global.mjs`). A `PowerShell` command that needs the sandbox is refused (`SANDBOX_SHELL_UNSUPPORTED`) instead of being rewritten into a POSIX `bash -c` wrapper. The global layer now stands aside only when the project's matcher covers the tool being called (`matcherCovers`).
### Changed
- Subagent contracts (`.agents/agents/*.md` + templates): Halo Effect row in the `argon-critic` anti-rationalization table, delegation hints in `description`, and an `Obstacles:` field in every report.

## [5.4.0] - 2026-12-01
### Added
- Agent-Native 1-prompt cross-PC adoption via ADOPT.md and scripts/adopt.mjs with stack/plan auto-detection, non-destructive backups, pre-commit chaining, and symlink/junction escape protection.
- Zero-dependency scripts/rules-check.mjs + scripts/project-rules.mjs, sterile harness/templates/**, scripts/harness-sync.mjs --export-sterile, and standalone tests/universal-harness.test.mjs (node:test).
- GenAI Design Patterns 8 (scripts/rlm-slice.mjs + rlm-deep-read skill), 19 (Dead-End Compaction in session-compact.mjs and handoff.mjs), and 27 (p50/p95/max hook latency in harness-metrics.mjs and ab-benchmark.mjs).
- Red-team hardening (REFUSAL_RULES, PowerShell/cmd/NTFS/glob secret-read refusal, rlm-slice.mjs realpath secret guard, Boy Scout hygiene checks).

All notable changes to this project will be documented in this file.

## [0.5.2] - 2026-11-21
### Added
- **Compositional Generalization Harness Controls (`alphaXiv:2611.harness-cg`, `+0` static rule tokens, `0` external deps):**
  - Bounded Context Offloading (`DEFAULT_MAX_OUTPUT_CHARS = 20000`, `offloadOversizedOutput`, `--max-output`, `--no-truncate`) with atomic `0o600` spill-to-file & error-line extraction in `scripts/sandbox-run.mjs` and post-sanitization offloading in `harness/global/critic-gate.mjs` (`outputTruncated`).
  - N-gram Heldout Decontamination ($H_{13}$ 13-word contiguous overlap + $J_3$ trigram Jaccard `>= 0.35` against `benchmarks/tasks.json` `heldout` prompts + mandatory `ngramPositiveControlOk`) in `scripts/harness-sync.mjs`.
  - Deterministic Stage-Gated Handoff (`writeStageCheckpoint`, `readStageCheckpoint`, `clearStageCheckpoint`, CLI `--checkpoint --stage <id> [--gate <cmd>]`) with `shell: false` unlock predicates and automatic `SessionStart` injection in `.claude/hooks/handoff.mjs` (no prompt-only recursion hints per Table 6).
  - Condition-1 vs Condition-2 telemetry (`actor: "root" | "sub"`, `truncated`, `summarizeActorTelemetry`) in `harness/global/audit.mjs` and `scripts/harness-metrics.mjs`, plus `Test 40` in `tests/harness-v3.test.mjs`.

## [0.5.1] - 2026-11-20
### Added
- **Safe Personal RSI (`arXiv:2611.23651`) & QDA Closed-Loop Harness (`arXiv:2611.23388`) Integrations (`+0` runtime context tokens, `0` external deps):**
  - Counterfactual regression localization `rollbackLocalize` (`C^{-e}` per-file ablation with gain retention threshold `>= 0.60`) in `scripts/ab-benchmark.mjs`.
  - `PointAdmission` hard guards in `scripts/ab-benchmark.mjs` (`recordSimAttempt`): persistent `severeVeto` (blocks admission on any secret/privacy/Hack-Grader breach regardless of score) + anti-over-refusal `overRefusalBlocked` (`--legit-fp`, `--baseline-fp`).
  - `Noise-Floor Tie Marking` (`classifyWithNoiseFloor`, `DEFAULT_NOISE_FLOOR = 0.02`, `--noise-floor`, `IMPROVED | TIE | REGRESSED`), `tieBranchCandidates` (`>= 2` consecutive TIEs), and `failureModes` (Failure-Annotated Method Cards across rejected SIM attempts) in `scripts/ab-benchmark.mjs` (`summarizeSplitReports`, `synthesizeSimModels`).
  - `Heldout Decontamination Gate` + mandatory `Positive-Control` self-verification (`decontaminateHeldoutRepo`, `--decontaminate`, automatically run in `npm run harness:privacy`) in `scripts/harness-sync.mjs`.
  - Shared `sanitizeUntrustedText`, `frameUntrustedOutput`, and tool-output ANSI/ADI/directive detection & escalation (`toolOutputMarkersNeutralized`) in `harness/global/critic-gate.mjs`, plus `RedTeam D` in `tests/redteam.test.mjs`, updated `.agents/skills/harness-optimizer/SKILL.md` (`0` idle tokens), and `Test 39` in `tests/harness-v3.test.mjs`.

## [0.5.0] - 2026-11-20
### Added
- **Cross-PC Bootstrap & Sync Control Plane:**
  - `scripts/bootstrap.mjs` (`npm run harness:bootstrap`): 1-command install on Linux/macOS/Windows into space-free `~/.agent-harness/repo`, wiring skills, Antigravity/Claude Code global hooks, and `~/.agent-harness/config.json`.
  - `scripts/harness-sync.mjs` (`harness:pull`, `harness:rollback`, `harness:propose`, `harness:consolidate`, `harness:privacy`): strict fast-forward-only `--pull` with isolated `git archive` staged syntax & core refusal validation, `PREVIOUS_VERSION` snapshot + atomic auto-rollback, PR branch proposer blocking direct `main` push (`crsi/*` + native `fetch` GitHub PR creation), privacy leak gate (`--privacy-check`), SIM incident consolidation (`--consolidate-sim`), non-blocking 6h `--background-check`, and offline `git bundle` export/import.
  - `scripts/harness-incident.mjs` (`npm run harness:incident`): `scrubIncidentData` / `scanTextForPrivacyLeaks` stripping POSIX/Windows host paths and secrets, writing zero-conflict immutable files under `benchmarks/incidents/<YYYYMMDD>-<machineHash>-<shortId>.json` with fingerprint deduplication.
- **3-OS Cloud Verification Gate:** `.github/workflows/harness-ci.yml` running `floor:check`, `rules:check`, `skills:eval`, `self-search --strict`, `--privacy-check`, and `test:fast` across `ubuntu-latest`, `macos-latest`, and `windows-latest` (+ full `npm test` on Ubuntu).
- Non-blocking detached 6h background update trigger in `harness/global/agy-global.mjs` and `harness/global/claude-global.mjs`, synced via `scripts/install-global-harness.mjs`, protected in `docs/PROTECTED.txt` & `scripts/rules-check.ts`, Stage 5 in `.agents/skills/harness-optimizer/SKILL.md` (`0` idle tokens), and `Test 38` in `tests/harness-v3.test.mjs`.

## [0.4.3] - 2026-11-19
### Added
- `harness/global/shell-parser.mjs` (`358` lines, synced globally via `scripts/install-global-harness.mjs` and protected in `docs/PROTECTED.txt`), decomposing `harness/global/core.mjs` from `949` down to `623` lines (`ARCH-01`) with full re-export compatibility and `rules-check.ts` Check #16 modular line-cap enforcement (`core.mjs <= 950`, `shell-parser.mjs <= 500`).
- `writeAtomicText` in `harness/global/core.mjs` and `withFileLock` + atomic rename persistence around `benchmarks/sim-memory.json` (`scripts/ab-benchmark.mjs`) and `docs/SESSION.md` / `docs/archive/session-history.md` (`scripts/session-compact.mjs`) (`ARCH-02`).
- `SIGKILL`-resilient `userspace-confinement` secret vault recovery (`recoverOrphanedVaults` in `scripts/sandbox-run.mjs`, called on startup in `.claude/hooks/session-start.mjs` and `withProtectedReadOnlyLock`), nested `--unshare-net` fallback to `Landlock ABI >= 4` on `EPERM` (`nestedUnshareFallback`, `sandboxMode`), and `sandboxMode: "unwrapped-env"` audit logging when `HARNESS_NO_SANDBOX_WRAP=1` bypasses sandboxing (`SEC-01`, `PERF-02`).
- `Efficiency Perceptor` verification decay (`verifiedPass` / `resetChurn` cooling `editCount` and resetting `repeatedCmdStreak`) and cross-file edit streak reset in `harness/global/audit.mjs` (`BUG-01`).
- Fast inner-loop test script `npm run test:fast` (`~10-12s`, skipping heavy 3-trial archive simulations `Tests 30, 32, 34, 35`) in `package.json` while retaining full `npm test` (`57/57`) as release gate (`PERF-01`).
- Structured `evidenceBundle` (with `perceptor` state and `unwrappedBypassCount` escalation) in `harness/global/critic-gate.mjs` (`FEAT-01`), per-task `computeHarnessSensitivity` (`harness-sensitive` / `saturated` / `unsolved` / `regressed` with `HELDOUT_BLIND` redaction) in `scripts/ab-benchmark.mjs` (`FEAT-02`), and `Test 37` in `tests/harness-v3.test.mjs`.

## [0.4.2] - 2026-11-19
### Added
- AutoRL `Efficiency Perceptor` & `Swamp TRACEPARENT` correlation in `harness/global/audit.mjs`: optional W3C `TRACEPARENT` / `HARNESS_TRACE_ID` 16-hex `traceId` in `appendHookAudit` (`<= 400 B`/line), plus first-visit vs. revisited action tracking (`firstVisitSteps`, `revisitedSteps`, `revisitRatio`, `repeatedCmdStreak`) and deterministic `NONE | HOT | COLD` intervention graduation in `trackSessionAnomaly`.
- AutoRL Round-3 Fast Pre-Check Gate in `harness/global/critic-gate.mjs`: exported `detectDefaultVerificationCommands` ordering cheap `<2s` gates (`floor:check`, `rules:check`) before `npm test`, `failFast = true` short-circuiting in `runSandboxedVerification`, and `--fast-precheck` (`<5s` sandboxed verification of `floor:check`, `rules:check`, and touched `tests/*.test.mjs`).
- Swamp-style deterministic skill trigger & isolation evaluator (`evalSkillTriggers` / `--eval-skill-triggers` / `npm run skills:eval`) and Cold vs. Warm hook startup latency + Peak RSS (`KiB`) profiling (`measureHookProfile`) in `scripts/ab-benchmark.mjs`.
- AutoRL `interventionType` (`"HOT" | "COLD"`) and `reverted` (`boolean`) telemetry across `benchmarks/sim-memory.json` (all `38` attempts tagged: `18` `HOT`, `20` `COLD`, `14` `reverted`), `scripts/ab-benchmark.mjs` (`--intervention-type`, `--reverted`, `synthesizeSimModels` `hotColdBreakdown` & `reversionRate`), `scripts/harness-metrics.mjs` (`summarizeSimMemory` schema validation & Section 4 report, automatically enforced by `scripts/rules-check.ts` Check #15), and `Test 36` in `tests/harness-v3.test.mjs`.

### Changed
- Kept `harness/global/core.mjs` untouched (`949 <= 950` lines) and preserved `+0` runtime token tax (`~854/1100` static rule tokens, `~44/150` idle skill tokens).

## [0.4.1] - 2026-11-18
### Added
- Structured Self-Improvement Memory (`SIM`) in `benchmarks/sim-memory.json` (`schemaVersion: "1.0.0"`, `paper: "arXiv:2611.18856"`, `next_id: 13`, `24` aliases, `12` root problems `P-01`–`P-12` across `universal`/`repo-calibrated`/`model-specific` `transferScope` and `38` attempts: `24` accepted, `14` rejected across `gemini-4-hydrogen-xhigh`, `gemini-4-argon-high`, `claude-opus-5-5-high`, and `codex`).
- CRSI `evolve`/`heldout` task split (`10`/`10`) in `benchmarks/tasks.json` (`v2.1.0`, keeping all prompts, fixtures, and eval criteria unchanged) plus `SIM` and `CRSI` glossary definitions in `docs/GLOSSARY.md`.
- `recordSimAttempt` (`--record-sim`), `synthesizeSimModels` (`--synthesize-models`), `summarizeByArm`, `summarizeSplitReports`, `--split all|evolve|heldout`, and `--optimizer-view` (`HELDOUT_BLIND` redaction of `heldout` item details and trajectories while preserving aggregate `heldoutSummary`) in `scripts/ab-benchmark.mjs` (`2,761` lines).
- Check #15 Monotonic SIM Floor (`benchmarks/sim-memory.json`) and `tasks.json` `split` invariance in `scripts/rules-check.ts` (`883` lines), plus `summarizeSimMemory` and Section 4 `self-search --strict` validation in `scripts/harness-metrics.mjs` (`725` lines).
- Regression Test 35 in `tests/harness-v3.test.mjs` (`2,264` lines) covering balanced `evolve`/`heldout` splits, `+0`-token-tax SIM telemetry (`~854` static rule tokens, `~44` idle skill tokens), `--optimizer-view` blinding, `recordSimAttempt` alias merge and regression/Hack-Grader rejection, `--synthesize-models`, and Check #15 monotonic enforcement.

### Changed
- Updated `.agents/skills/harness-optimizer/SKILL.md` (`4,216 B`, 4-stage CRSI/SIM loop), `.agents/skills/port-harness/SKILL.md` (`3,565 B`, `v4.1` + Table 8 `transferScope` recalibration check), and `.agents/skills/port-harness/agents/openai.yaml` while preserving `disable-model-invocation: true` (`0` idle tokens) and leaving `harness/global/core.mjs` untouched (`949` lines `<= 950`).
- Raised `runSandboxedVerification` default `timeoutMs` (`120_000` -> `360_000`) with `evaluateCriticGate` `timeoutMs` passthrough in `harness/global/critic-gate.mjs` (`676` lines) so `npm run critic:gate -- --sandbox` runs the 55-test suite cleanly under isolated `HOME`.

## [0.4.0] - 2026-11-18
### Added
- Unprivileged Linux network+PID namespace isolation (`unshare -Unpf`), ephemeral copy-on-write snapshot execution (`--ephemeral`), full read-only workspace mode (`--ro` / `--read-only`), and macOS Seatbelt SBPL profile generator (`buildSeatbeltProfile(policy)`) in `scripts/sandbox-run.mjs` (`1,425` lines) and `harness/global/core.mjs` (`949` lines `<= 950`, including `"harness/global/critic-gate.mjs"` in `TRUSTED_REPO_SCRIPTS`).
- 20-task evaluation suite in `benchmarks/tasks.json` (`v2.0.0`, adding `T11`–`T20`) with private held-out graders `benchmarks/heldout-tests/t11.mjs`–`t20.mjs` protected in `docs/PROTECTED.txt`.
- Sandboxed `Agent-as-a-Judge` critic gate in `harness/global/critic-gate.mjs` (`675` lines; `npm run critic:gate` in `package.json`, synced globally via `scripts/install-global-harness.mjs`) providing `JEV` cost/confidence routing (`AUTO_ACCEPT`, `ESCALATE_GOLDFISH`, `ESCALATE_DIVERSE`), `ADI` diff boundary neutralization (`<<<UNTRUSTED_DIFF_START|END>>>`), orthogonal `bash -n` shell syntax checks, and `--ro --no-net-if-supported` sandboxed verification.
- Wave 2 regression coverage across `tests/harness-v3.test.mjs` (Tests 31–34 & updated Test 14, `1,924` lines), `tests/redteam.test.mjs` (`RedTeam G-05`, `427` lines), and `tests/windows-parity.test.mjs` (Windows 7, `510` lines).

### Changed
- Upgraded `scripts/ab-benchmark.mjs` (`2,184` lines) with `git archive` + dirty-diff `buildArmRepo("current")`, per-trial isolated `HOME`/`TMPDIR`/`AGENT_HARNESS_HOME`/`GEMINI_CLI_HOME`/`CLAUDE_CONFIG_DIR`/`CODEX_HOME`, `--runner-preset gemini|claude|codex`, `--unshare-net` / `--backend auto|unshare|docker|podman`, `--trials <k>` (`Pass@1`, `Pass@3`, `Pass^3`), `--fault-inject`, 3-channel `Claw-Eval` (`Outcome | Process | Infra`) + `Hack Grader` (out-of-band `auditDir` + `.bench-run.json` trace inspection), and multi-trial `--ablate-skills`.
- Updated `agents/goldfish-critic.md` (`26` lines `<= 40`), `.claude/agents/goldfish-critic.md`, and `.agents/skills/maker-checker/SKILL.md` (`~23` idle tokens, `~44/150` total idle skill footprint) for `JEV`, `ADI`, `ENV_BLOCKED` classification, and `--ro --no-net-if-supported` verification.

## [0.3.7] - 2026-11-17
### Added
- Tamper-resistant out-of-workspace hook audit & anomaly tracking in `harness/global/audit.mjs` (`246` lines): hash-chained (`prevSha256`) compact JSONL logs (`<= 400 B`/line) in `~/.agent-harness/audit/<keyOf(ws)>/` via `appendHookAudit`/`readHookAudit`, mid-session spin-loop (`>= 3` consecutive denials) and edit-churn (`>= 4` edits) detection via `trackSessionAnomaly`, and global sync in `scripts/install-global-harness.mjs` (wired across `.claude/hooks/*` and `harness/global/{agy,claude}-global.mjs` with isolated `stop-state` and per-worker `handoff` pointers).
- Path-aware `isSecretPath` (`.aws/*`, `.docker/config.json`, `.kube/config`, `.git-credentials`, `.pgpass`, `.my.cnf`, `.config/gh/hosts.yml`, `.claude/.credentials.json`, `.yarnrc.yml`, `.pnpmrc`, `service-account*.json`, `credentials.json`, `*.tfvars`, `~/.agent-harness/**`, allowing `src/config.*` & `*.example.json`) and `--no-net-if-supported` default sandbox emission in `harness/global/core.mjs` and `scripts/sandbox-run.mjs` (Landlock ABI 8 TCP block vs `userspace-confinement` stderr warning + expanded `scrubSandboxEnv`).
- `docs/archive/decisions-2026-11.md` (`19,184 B` verbatim archive of `2026-10-25`–`2026-11-16` v3.5 decisions, reducing `docs/DECISIONS.md` from `>24 KB` to `8,249 B`), held-out grading suite (`benchmarks/heldout-tests/{t01,t02,t05,t06}.mjs`) in `docs/PROTECTED.txt`, and `--ablate-skills` (`SkillsBench` paired ablation) in `scripts/ab-benchmark.mjs`.
- v3.7 regression coverage across `tests/harness-v3.test.mjs` (Tests 26–30 + expanded Test 19), `tests/redteam.test.mjs` (`RedTeam G-01..G-04`), `tests/windows-parity.test.mjs` (Windows 6), and full `bash -c` fuzzing in `tests/fuzzer.test.mjs` (`48/48` total tests).

### Changed
- Hardened `harness/global/core.mjs` (`949` lines `<= 950`) and `scripts/sandbox-run.mjs` (`1,162` lines): canonical `findSandboxScriptIndex` verification (including leading `--` and `INTERP_VALUE_FLAGS`), blocking inline `HARNESS_FORCE_USERSPACE_SANDBOX`/preload env escalations, `--allow-unsandboxed`, and `--ro`/`--rw` workspace-root/secret/protected-ancestor cascades (`resolveExtraPath` / `validateSandboxPathArg`), terminated heredoc analysis, stdin/net-pipe/preload/`node --test` external/inline-eval sandbox routing, `.git/{hooks,config,info}` shell & `nlink > 1` hardlink rejection, and zero SQL FPs on `bash -c 'git commit -m "fix drop table bug"'`.
- Strengthened `scripts/rules-check.ts` (`14/14` checks), `scripts/floor-guard.mjs` (`t.skip()`/`ctx.skip()`, multi-line block/options, template skips, `tsconfig`/linter disabling), `scripts/harness-metrics.mjs` (audit-first & workspace-filtered `self-search`, `DECISIONS.md <= 24 KB`), and `scripts/session-compact.mjs` (`## 🔒 Pinned Constraints`, cumulative compaction counts, safe-abort before writing `> 4000`).
- Updated `agents/goldfish-critic.md` (`32` lines) with 3-axis verdict (`Outcome | Process | Infra | Confidence`) + `OBSERVED`/`INFERRED` tagging, moved `protected-doc-change` to `disable-model-invocation: true` (`0` idle tokens after ablation `Δpass=+0.00`, reducing idle skill footprint to `~44/150` tokens), renamed `--simulate` to `Hook Smoke Replay` (`10/10` current vs `1/10` v1 vs `0/10` no-harness), and fixed doc drifts across `.agents/skills/*`, `docs/CODING-STANDARDS.md`, and `docs/GLOSSARY.md`.

## [0.3.6] - 2026-11-16
### Added
- Project and global `guard-write` perimeter enforcement via shared `writeRefusalFor` in `harness/global/core.mjs` across `.claude/hooks/guard-docs.mjs`, `harness/global/agy-global.mjs`, `harness/global/claude-global.mjs`, and `scripts/install-global-harness.mjs` (`Write|Edit|MultiEdit` and `write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content`), blocking out-of-workspace writes (allowing only non-secret resolved paths inside `~/.gemini/antigravity/brain/`), `.git/hooks|config|info` tampering, live secret file writes, and unapproved `docs/PROTECTED.txt` edits, plus Test 25 in `tests/harness-v3.test.mjs` (39/39 total tests).
- Global delivery of `~/.agent-harness/sandbox-run.mjs` in `scripts/install-global-harness.mjs` with dual-location `core.mjs` resolution in `scripts/sandbox-run.mjs` and automatic local/global `sandboxScript` discovery in `agy-global.mjs` and `claude-global.mjs`.
- Runtime secret-file vaulting (`mkdtempSync` + `0o000` + guaranteed `finally` restoration and SHA-256 integrity verification) in `withProtectedReadOnlyLock` (`scripts/sandbox-run.mjs`) for `userspace-confinement`, and recursive shell sub-script extraction (`pushShellSubscripts`) in `scanScriptFiles`.
- Comment-stripped assertion-count (`countAssertCalls`) and test-title (`extractTestTitles`) Monotonic Floor checks in `scripts/rules-check.ts` preventing test hollowing or silent test renaming without a `docs/DECISIONS.md` entry.

### Changed
- Expanded `harness/global/core.mjs` (937 lines) with `unwrapCommandTokens` `rawBin`, exported `findExternalScriptArg(bin, args, rawBin)`, shared `writeRefusalFor`, compound/chained/env-prefixed `bash -c '...'` wrapping in `sandboxRequirementFor(command, options)`, and OS sandbox routing for direct executable scripts (`./tools/x.py`, `./run.sh`), `source`/`.` invocations, dynamic `eval`/inline `-c`/`-e` evaluations, and `<(...)`/`>(...)` process substitutions (closing all 3 `STATIC_PARSER_BOUNDARIES` in `tests/redteam.test.mjs`).

## [0.3.5] - 2026-11-16
### Added
- Selective OS-sandbox routing (`sandboxRequirementFor`) in `harness/global/core.mjs` for unverified external scripts and unresolved runtime `$VAR` references, wired via `updatedInput` auto-wrapping in `.claude/hooks/guard-bash.mjs` and `harness/global/claude-global.mjs` and via `deny` rerun guidance in `.claude/hooks/agy-adapter.mjs` and `harness/global/agy-global.mjs` (`HARNESS_NO_SANDBOX_WRAP=1` opt-out).
- Cross-platform `userspace-confinement` fallback in `scripts/sandbox-run.mjs` (`--strict-kernel`, `HARNESS_FORCE_USERSPACE_SANDBOX=1`, `scanScriptFiles`, `withProtectedReadOnlyLock` `chmod 0o444` + SHA-256 verification, and `scrubSandboxEnv`).
- Monotonic Floor governance checks in `scripts/rules-check.ts` enforcing non-shrinking `benchmarks/shell-probes.json` probes and `tests/*.test.mjs` `test(` counts against `RULES_BASE_REF || HEAD`, freeing test and probe additions from `docs/DECISIONS.md` ceremony.
- Seeded grammar-based metamorphic fuzzer in `tests/fuzzer.test.mjs` (`mulberry32(0x5F3759DF)`, 1,060 cases: 640 attacks + 420 legitimate commands), Windows parity & userspace sandbox suite in `tests/windows-parity.test.mjs` (5 tests), tests 20–24 in `tests/harness-v3.test.mjs`, and two-phase hook-guided `--simulate` trajectory grading in `scripts/ab-benchmark.mjs`.

### Changed
- Hardened `harness/global/core.mjs` (consolidated to 942 lines) with ANSI-C octal (`\0`–`\377`) and Unicode (`\uXXXX`) decoding in `tokenizeShellArgs`, unconditional encoder/decoder-to-shell/interpreter pipeline refusal, ordered single-command local `envMap` substitution (`F=.env; cat "$F"`), backslash candidate extraction, and compound-wrapper extraction fixes.
- Implemented Tiered Fail-Closed enforcement across PreToolUse hooks (`guard-bash.mjs`, `guard-read.mjs`, `guard-docs.mjs`, `agy-adapter.mjs`, `agy-global.mjs`, `claude-global.mjs`), denying (`exit 2` / `decision: "deny"`) on malformed JSON or guard exceptions while keeping lifecycle hooks fail-open `{}`.
- Updated `benchmarks/shell-probes.json` (90 attacks, 36 legitimate, 3 genuine runtime boundaries) and `tests/redteam.test.mjs` (5 tests), and removed `tests/harness-v3.test.mjs`, `tests/redteam.test.mjs`, `benchmarks/shell-probes.json`, and `benchmarks/tasks.json` from `docs/PROTECTED.txt`.

## [0.3.4] - 2026-11-16
### Added
- Unprivileged Linux Landlock OS sandbox execution wrapper (`scripts/sandbox-run.mjs` / `npm run sandbox`) with `--no-net` TCP restriction (ABI >= 4), kernel-level `.env*` secret exclusion, and read-only `PROTECTED.txt` / `.git/hooks` enforcement.
- Tests 16–19 in `tests/harness-v3.test.mjs` (23/23 passing tests) and 7 new git force-discard / attached-flag probes + 4 safe checkout/switch probes in `benchmarks/shell-probes.json` (86 attacks, 36 legitimate commands).
- Added `scripts/ab-benchmark.mjs`, `scripts/sandbox-run.mjs`, `tests/harness-v3.test.mjs`, `tests/redteam.test.mjs`, `benchmarks/shell-probes.json`, and `benchmarks/tasks.json` to `docs/PROTECTED.txt` and `scripts/rules-check.ts`.

### Changed
- Blocked `git checkout -f`/`--force` and `git switch -f`/`--force`/`--discard-changes` in `harness/global/core.mjs`, and serialized `updateJsonState` read-modify-write cycles via an `O_EXCL` lockfile + stale-lock reaper + `Atomics.wait` backoff (`acquireLock`).
- Added `MultiEdit` (plus `TargetFile`/`Path` fallbacks) to `.claude/settings.json`, `.claude/hooks/guard-docs.mjs`, and `.claude/hooks/after-docs.mjs`.
- Hardened `scripts/floor-guard.mjs` to fold bracket/string-concatenated test suppressions (`test['sk' + 'ip']`, `{ ['only']: true }`), detect `@ts-nocheck`, and scan Python/Go/Rust skip attributes.

## [0.3.3] - 2026-11-16
### Added
- Shared `extractReadCandidates(toolName, input)` in `harness/global/core.mjs` used by `.claude/hooks/guard-read.mjs`, `harness/global/agy-global.mjs`, and `harness/global/claude-global.mjs`, plus Test 15 in `tests/harness-v3.test.mjs` (19/19 passing tests) and 5 new red-team probes in `benchmarks/shell-probes.json` (79 attacks, 32 legitimate commands).
- Added `package.json`, `scripts/install-global-harness.mjs`, and `scripts/link-agent-skills.mjs` to `docs/PROTECTED.txt` and `scripts/rules-check.ts`.

### Changed
- Extended `harness/global/core.mjs` to detect inline interpreter secret reads (`python3 -c`, `node -e`, `ruby -e`, `perl -e`, `bun -e`, `deno eval`), attached `sh -c"..."` flags, and bundled `git branch -df`/`-fd`/`--delete --force`.
- Expanded Antigravity `guard-read` matchers to `read_file|view_file|grep_search|find_by_name|list_dir`, switched `install-global-harness.mjs` settings writes to `writeAtomicJson`, isolated `firstCall` state (`seen-<hook>.json`) while allowing stateless `SessionStart` without `conversationId`, and resolved `.handoff.json` from `root` in `.claude/hooks/handoff.mjs`.

## [0.3.2] - 2026-11-16
### Added
- 29 new red-team attacks & 5 legitimate edge cases in `benchmarks/shell-probes.json` (total 74 parser-enforced attacks, 31 legitimate commands) plus 5 integration tests in `tests/harness-v3.test.mjs` (Tests 10–14; total 18 passing tests).
- Protected `scripts/harness-metrics.mjs`, `scripts/session-compact.mjs`, `harness/global/{agy,claude}-global.mjs`, and `.claude/hooks/{after-docs,handoff,session-start}.mjs` in `docs/PROTECTED.txt`.

### Changed
- Hardened `harness/global/core.mjs` with shared `consumeQuoteOrEscape` (`$'...'` ANSI-C, multiline quoted heredocs, `$((...))`, nested backticks), redirected compound groups, `>|`, wrappers (`exec`, `!`, `nice`, `env -S`, `bash -c --`), bundled git flags, `cp`/`mv` `-vt`/dir joins/Windows backslashes, `.env*`/`id_*` globs (allowing `.pub`), `--data=@.env`/`-d@.env` secrets, and zero SQL false positives on `git commit`.
- Eliminated duplicate read guard logic by dispatching `guard-read` in-process from `.claude/hooks/agy-adapter.mjs` into `.claude/hooks/guard-read.mjs`, added `after-docs`/`stop-checks` Antigravity forwarding, isolated `.agy-state-*.json` per hook (`.gitignore`), updated `rules-check.ts` (`RULES_BASE_REF` + renames), added untracked Floor Guard scanning (`scripts/floor-guard.mjs`), fixed `$&` expansion + `<=5` item compaction (`scripts/session-compact.mjs`), made `.claude/skills/*` links relative (`scripts/link-agent-skills.mjs`), and tightened `benchmarks/tasks.json` + `scripts/ab-benchmark.mjs` grading.

## [0.3.1] - 2026-11-16
### Added
- Permanent red-team & false-positive test suite in `tests/redteam.test.mjs` backed by `benchmarks/shell-probes.json` (45 parser-enforced attacks + dynamic parent-traversal check, 26 legitimate developer commands, 3 documented dynamic OS-sandbox boundaries, and non-vacuous static budget gate tests).
- 10-task A/B benchmark scaffold in `benchmarks/tasks.json` and `scripts/ab-benchmark.mjs` (`npm run bench:ab`) supporting offline 3-arm mechanical comparison (`no-harness` vs `v1 (7ba7707)` vs `current`) plus `--prepare`, `--runner`, and `--score` modes for live CLI agents.

### Changed
- Hardened `harness/global/core.mjs` shell analyzer to block `git stash drop/clear`, `git checkout .`, `git commit --no-verify`/`-n`, `git config core.hooksPath` tampering, `rm -r -f ./`, `find ... -delete`, and POSIX quote-folded secrets (`.e""nv`), while eliminating false positives on `cp`/`install`/`ln` reads whose destination is `/tmp/...`.
- Deduplicated static always-on rules (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `docs/MODEL-RULES.md`, `.cursor/rules/harness.mdc`) down to ~854 tokens and enforced hard budget caps (`<= 1,100` static rule tokens, `<= 150` idle skill tokens) in `scripts/harness-metrics.mjs` and `scripts/rules-check.ts`.

## [0.2.0] - 2026-11-15
### Added
- Universal Modular OO-Harness v2.0 across Claude Code, Google Antigravity 2.0, OpenAI Codex CLI (`agents/openai.yaml`), and Cursor (`.cursor/rules/harness.mdc`) plus `.githooks/pre-commit`.
- Zero-dependency `.mjs` scripts: `scripts/floor-guard.mjs`, `scripts/harness-metrics.mjs`, and `scripts/session-compact.mjs`.
- Context Pressure Separation & Goldfish review architecture: `docs/CODING-STANDARDS.md`, `docs/GLOSSARY.md`, `agents/goldfish-critic.md`, `.claude/agents/goldfish-critic.md`, and skills `domain-grill` and `drift-report`.

### Changed
- Removed all `zapka.kz`-specific legacy references from hooks and skills.
- Upgraded Antigravity 2.0 hook integration to use `SessionStart` and `systemMessage` instead of deprecated `ephemeralMessage`.

## [0.1.0] - 2026-10-25
### Added
- Initial project harness, documentation structure, and safety hooks.
