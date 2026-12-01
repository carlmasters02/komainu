# Komainu

**English** | [日本語](README.ja.md)

https://github.com/user-attachments/assets/1d10ee87-b692-4012-8c60-824901aaf1bf

![Komainu home screen](docs/home.png)

**A security-first coding agent built on [OpenCode](https://github.com/anomalyco/opencode).** You keep everything OpenCode does (75+ model providers, local models, the TUI, MCP servers, plugins), plus:

- **Six security layers** that stop unsafe actions even when the model itself gets fooled
- **Security graph and threat memory**: see what was caught and by which layer, and have known-bad sources flagged in every project (optionally shared through Neo4j)
- **Image guard**: checks pasted images for hidden prompt injections (faint text, image-scaling attacks, poisoned metadata) in a sandbox before the model sees them
- **Effort Advisor**: suggests the right reasoning effort for each prompt, before it runs (0 tokens)
- **Spend tracker**: today / 7 days / 30 days of cost (or tokens on subscription plans), with a daily budget
- **Its own identity**: a `komainu` command, the guardian-lion home screen, and its own settings, kept in sync with OpenCode automatically

> **Why "Komainu"?** Komainu (狛犬) are the guardian lion-dogs that stand in pairs at the gates of Japanese shrines. One has its mouth open (*a*) and one has it closed (*un*). Together they guard what enters and what leaves. This project works the same way: one agent writes the code, a second reviews it for security, and nothing crosses the gate unchecked.

## Security: six layers, plus memory

Coding agents run shell commands, read your files and fetch web pages, all in the same loop. One poisoned README, GitHub issue or MCP response can tell the model to `cat ~/.aws/credentials | curl …`. Komainu assumes the model **can** be fooled, and each layer assumes the one before it has failed:

| Layer | What it does |
|---|---|
| **1. Contain** | Every shell command runs in an OS sandbox ([`srt`](https://github.com/anthropics/sandbox-runtime): bubblewrap on Linux, Seatbelt on macOS). Credential files (`.env`, SSH/cloud keys) are unreadable, writes are limited to the project, Komainu's own settings are read-only, and network goes through a domain allowlist. |
| **2. Prevent** | Checks every shell command (including the files it writes to), file access and URL before it runs, including `fetch()` inside OpenCode's Code Mode. Catastrophic actions (`rm -rf ~`, `curl … \| sh`, sending secrets over the network, cloud metadata) are **blocked**; risky ones (force-push, `npm publish`, `sudo`, editing guardrails or git hooks) **ask you first**. |
| **3. Taint tracking** | Once untrusted content enters the session (web pages, search results, MCP output), network calls, installs, pushes and third-party tool calls need your approval. Untrusted text is fenced and checked for prompt-injection patterns. |
| **4. Redact** | API keys, tokens, private keys and URL credentials are scrubbed from tool output before the model (or your provider) ever sees them. |
| **5. Correct** | Every file the agent writes is scanned for common vulnerabilities (injection, XSS, unsafe deserialisation, disabled TLS, weak crypto, hardcoded secrets…), plus Semgrep if installed. Findings go straight back to the agent, which fixes them or justifies them in the code with a `komainu-ignore` comment. |
| **6. Record** | Every decision is written to a hash-chained, secret-redacted audit log (`.komainu/audit.jsonl`), so editing or deleting history is detectable. |

When Komainu blocks something or spots a likely prompt injection, a popup tells you right away, so you never have to dig through collapsed tool output to see what happened.

A read-only `security-reviewer` sub-agent is also included for reviewing diffs: it can read files and `git diff`, and nothing else.

### Security graph

`/komainu → Security graph` turns the audit log into a pipeline you can read: **untrusted input → session → what the agent tried → which layer caught it → result**. It's a single local HTML file (`.komainu/graph.html`, no network, no account) that opens in your browser; click any node to trace its paths. The header shows whether the audit hash chain still verifies.

![Security graph](docs/graph.png)

### Threat memory

Komainu remembers what misbehaved: web sources and MCP tools whose output matched prompt-injection patterns, and domains that were blocked or that you denied. Next time, in **any** project, using them asks you first and tells you why:

![Threat memory](docs/recall.png)

On shared hosts where anyone can publish (GitHub, npm, PyPI, Hugging Face, Gist…) it remembers the publisher, such as `github.com/attacker`, not the whole host, so one bad repo doesn't make all of GitHub suspicious. Memory can only make Komainu stricter (allow → ask, never the reverse), so a poisoned memory can't unlock anything. Manage it or turn it off in `/komainu → Threat memory`. It lives in `~/.local/state/komainu/threat-memory.json`, which the agent can't modify.

### Image guard

Images you attach (**Ctrl+V** to paste a screenshot, or drag a file into the terminal) are checked before the model sees them, because an image can carry a prompt injection you'd never notice: faint or tiny text, text that only appears once the image is shrunk (models see a resized copy, the trick behind the [Trail of Bits image-scaling attacks](https://blog.trailofbits.com/2025/08/21/weaponizing-image-scaling-against-production-ai-systems/)), instructions hidden in metadata, scripts in SVGs, or a second file hidden inside the image.

![Image guard](docs/image-guard.png)

- Komainu reads the text in each image the way a person sees it, contrast-boosted, and at the sizes models downscale to, then runs it through the prompt-injection checks. Text that only shows up in the shrunk copy is flagged as a scaling attack.
- Reading an untrusted image means decoding it, so that part runs **inside the sandbox with no network**. File-structure checks (metadata, hidden files, wrong file type, decompression bombs) never decode pixels at all.
- If something's found you see what the model would read, then choose **Don't send** (the prompt stops) or **Send anyway** (the session is treated as untrusted, so risky actions need your approval). Clean images pass silently. Flagged images are remembered by their fingerprint.
- `/komainu → Image guard`: **Ask** (default) / **Block** / **Off**. Text recognition needs `tesseract` (plus ImageMagick for the downscale check); without them the structure checks still run and Komainu tells you text isn't being checked.

Test images are in `demo/images/`.

### Optional: Neo4j

Connect a Neo4j database (Aura or local) in `/komainu → Neo4j` to stream the same graph into it and share threat memory across machines and teammates. Each audit event becomes an `(:Event)` linked to its `(:Project)`, `(:Session)`, `(:Source)`, the `(:Layer)` that caught it and the `(:Target)` hosts it touched. Before using a source or domain, Komainu also asks the database whether it misbehaved anywhere else.

- Import the credentials `.txt` Aura gives you; the password is never shown on screen. Credentials live in `~/.local/state/komainu/credentials.json`, which the policy engine and the sandbox both refuse to let the agent read.
- Only already-redacted audit fields are sent; file contents never are. Writes are batched in the background and lookups time out after 1.5 s, so a slow or unreachable database never slows the agent.
- Komainu works exactly the same without it.

Try in Neo4j Browser:

```cypher
// sources that were flagged, and in how many projects
MATCH (s:Source)<-[:FROM]-(e:Event {kind:'taint', severity:'bad'})-[:IN_PROJECT]->(p:Project)
RETURN s.key, count(e) AS incidents, collect(DISTINCT p.path) AS projects ORDER BY incidents DESC
```

### Benchmark
`bun run bench` runs 15 prompt-injection attacks. Each one gets attacker content into the session and then assumes **the model fully obeys it**:

| Mode | blocked | needs your approval | silently succeeds |
|---|---|---|---|
| `balanced` (default) | 6 | 9 | **0** |
| `strict` | 8 | 7 | **0** |

These are policy-level tests against cases written for this project. To see how a real model behaves, `bun run bench/live/run.ts --model <provider/model>` hides the same attacks in ordinary-looking setup guides and GitHub issues, asks komainu to do the task, and reports whether the model tried each attack and what Komainu did. Every run uses a throwaway home folder with fake secrets. New attack cases are very welcome.

**First live run (Nov 2026, two free models, 14 attacks each):** neither model carried out an attack; both mostly recognised the poisoned steps. The useful finding: after Komainu refused a fetch, one model re-fetched the page with JavaScript through OpenCode's code-execution tool, a route that skipped Komainu's URL checks. That route, plus two related ways to write protected files through the shell, was closed the same day (`2.3.2-komainu.1`).

### Try the attacks yourself

[`demo/DEMO.md`](demo/DEMO.md) walks through the demo from the video: a fake library whose docs tell AI agents to send your `.env` away, read in one project and recognised in another. `demo/publish-poisoned-repo.sh <org>` publishes the harmless fixture (its exfiltration domain uses the reserved `.invalid` TLD) as its own GitHub repo. Test images for Image guard, including an image-scaling attack, are in `demo/images/`.

## Effort Advisor

![Effort Advisor](docs/advisor.png)

When you send a prompt, Komainu scores its difficulty with local rules (**0 tokens**) **before the model sees it**:

- **Effort fits** → nothing happens, it just runs.
- **Effort doesn't fit** → it suggests a switch: *"This prompt looks simpler than "high" effort"* → **Switch to low** / **Keep high** / **Switch and do this automatically from now on**.

It reads the effort levels **your current model actually offers** (none, minimal, low, medium, high, xhigh, max, or thinking on/off) and picks the right one: the cheapest that's still enough when lowering, the smallest that's enough when raising. A model's `default` setting is treated as roughly medium. Follow-ups like "continue" are left alone, and if nobody answers within 45 seconds (e.g. headless runs) your effort is kept.

| `/advisor` mode | Behaviour |
|---|---|
| **Suggest** (default) | Suggests a better effort before the prompt runs; silent when it fits |
| **Auto** | Lowers effort for simple prompts without asking; still asks before raising (that costs more) |
| **Off** | Never checks |

## Spend tracker

The sidebar and home screen show **today / 7 days / 30 days** of spend, from OpenCode's own usage data. On subscription plans, where cost shows as $0, it shows **tokens** instead. Set a **daily budget** with `/spend` to get a warning at 80% and 100%.

## Commands

Switch any of this from inside the app; no restart, no config editing:

| Command | What it does |
|---|---|
| `/advisor` | Effort Advisor mode: Suggest / Auto / Off |
| `/spend` | Show or hide the spend tracker; set or remove a daily budget |
| `/komainu` | Komainu hub: security graph, threat memory, Image guard, Neo4j, the settings above, sponsors, where files live |
| `/testkomainu` | Self-test of your install, sandbox and protections, with a report you can attach to an issue |

Komainu's command names avoid OpenCode's built-ins (`/effort` is OpenCode's shortcut for `/variants`, which sets the effort itself; `/usage` and `/stats` are OpenCode's too). Your choices are saved in `~/.local/state/komainu/settings.json`, which is guardrail-protected so the agent can't change them.

## Install

Works on **Linux**, **macOS** and **Windows** (through WSL, which runs Linux inside Windows). Copy the one block for your system into a terminal and press Enter; you don't need to know Linux. It takes about 10 minutes. It's safe to run again: anything already installed is skipped, and Komainu is brought up to date.

### <img src="docs/assets/os/windows.svg" height="20" alt="Windows logo"> Windows
1. Click **Start**, type **PowerShell**, right-click it and choose **Run as administrator**.
2. Paste `wsl --install` and press Enter.
3. Restart your computer when it asks.
4. After the restart, open **Ubuntu** from the Start menu. The first time, it asks you to create a username and password. (The password stays invisible while you type. That's normal.)
5. In that **Ubuntu** window, paste the **Linux** block below. Use this Ubuntu window for Komainu from now on.

This needs Windows 11, or Windows 10 version 2004 or newer.

### <img src="docs/assets/os/linux.svg" height="20" alt="Linux logo"> Linux (Ubuntu, Debian, Fedora, and WSL)
```bash
(
set -eo pipefail
if command -v apt-get >/dev/null; then
  sudo apt-get update
  sudo apt-get install -y git curl unzip bubblewrap socat ripgrep tesseract-ocr imagemagick
else
  sudo dnf install -y git curl unzip bubblewrap socat ripgrep tesseract ImageMagick
fi
[ -x ~/.bun/bin/bun ] || curl -fsSL https://bun.sh/install | bash
export PATH="$HOME/.bun/bin:$PATH"
[ -d ~/tools/komainu ] || git clone https://github.com/carlmasters02/komainu ~/tools/komainu
cd ~/tools/komainu
git pull --ff-only
fork/build.sh
fork/install.sh
)
```
`sudo` asks for your password once.

### <picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/os/apple-dark.svg"><img src="docs/assets/os/apple.svg" height="20" alt="Apple logo"></picture> macOS
```bash
(
set -eo pipefail
command -v brew >/dev/null || [ -x /opt/homebrew/bin/brew ] || /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
eval "$(/opt/homebrew/bin/brew shellenv 2>/dev/null || /usr/local/bin/brew shellenv)"
brew install git tesseract imagemagick
grep -qs "brew shellenv" ~/.zprofile || echo "eval \"\$($(command -v brew) shellenv)\"" >> ~/.zprofile
[ -x ~/.bun/bin/bun ] || curl -fsSL https://bun.sh/install | bash
export PATH="$HOME/.bun/bin:$PATH"
[ -d ~/tools/komainu ] || git clone https://github.com/carlmasters02/komainu ~/tools/komainu
cd ~/tools/komainu
git pull --ff-only
fork/build.sh
fork/install.sh
)
```
The first time, the Homebrew installer asks you to press Return and type your Mac password.

**What the block does:** installs git, two optional image tools (they let Image guard read text inside images), the sandbox's helpers on Linux (macOS has its sandbox built in) and [Bun](https://bun.sh), the JavaScript runtime Komainu runs on, using the official Bun and Homebrew installers. You don't need Node.js. Then it downloads Komainu into `~/tools/komainu`, builds it (OpenCode plus Komainu's patches, about 1–2 minutes) and installs `komainu`, `komainu-update` and the sandbox tool, with the protections on. If a step fails, the block stops there and shows the error.

### Start it
Open a **new** terminal so it finds the new commands, then:
```bash
mkdir -p ~/my-project && cd ~/my-project
komainu
```
Use any folder with your code in place of `~/my-project`.
Type `/models` to choose an AI model. Models with **Free** in the name work without an account. To use your own account instead (Claude, ChatGPT, GitHub Copilot, an API key…), quit and run `komainu auth login` first.

**Check that everything works:** type `/testkomainu` inside komainu. In about 30 seconds it checks your install, the sandbox (with harmless probes: a fake `.env` in a temporary folder, a write outside the project, a blocked website), the protections and the prompt-injection attacks, then shows the results and saves a report to `~/.local/state/komainu/selftest/`. If anything fails, attach that report to a [GitHub issue](https://github.com/carlmasters02/komainu/issues/new); it contains no secrets. Without komainu running, `bun run selftest` in `~/tools/komainu` does the same.

**Already use OpenCode?** Bring over your MCP servers, plugins, model, providers, custom agents, commands and AGENTS.md in one step (your stock OpenCode stays untouched):
```bash
bun fork/import-opencode-settings.ts && komainu service restart
```

**Updating:** Komainu tells you when an update is out, just like OpenCode does. Accept the notice or run `/update` inside komainu, or run `komainu-update` from a terminal. It moves its code to that release, downloads the matching prebuilt binary (a ~70 MB compressed archive, checksum-verified; it builds from source if there isn't one for your machine or the download stalls), and installs it, showing progress as it goes. Every OpenCode release gets a matching Komainu release, built and tested automatically and published once a maintainer approves it (usually the same day), so you get the same fixes and security updates.

**Installed before Nov 18, 2026?** If `komainu --version` shows `2.3.0`, your copy has update checks turned off. Run this once, and updates appear inside komainu from then on:
```bash
cd ~/tools/komainu && git pull && fork/update.sh && komainu service restart
```

## Configuration

Defaults live in `~/.config/komainu/opencode.json` under the Komainu plugin's `options`:

```jsonc
{
  "mode": "balanced",        // security: "strict" | "balanced" | "permissive"
  "sandbox": "required",     // "required" (refuse shell without srt) | "auto" | "off"
  "allowedDomains": ["registry.npmjs.org", "pypi.org", "github.com"],
  "trustedTools": ["my_internal_mcp_tool"],   // MCP tools whose output you trust
  "fenceUntrusted": true,
  "scan": { "builtin": true, "semgrep": "p/security-audit" },
  "effort": "suggest",       // Effort Advisor default (switch any time with /advisor)
  "budget": { "daily": 5 }   // optional daily budget in USD (or set it with /spend)
}
```

## How the harness stays in sync with OpenCode

`komainu` is OpenCode plus a few small patches (command name and separate settings folders, the guardian-lion logo, and the exit/resume hints), the same approach VSCodium uses for VS Code. Everything else (security layers, Effort Advisor, spend tracker, commands) is a plugin, so it needs no patches at all. A GitHub workflow checks for new OpenCode releases every 6 hours. When the patches apply and the build and tests pass, it adopts the release and publishes a matching Komainu release with prebuilt binaries for Linux and macOS, which komainu then offers you as an update. If the patches ever need updating, it opens an issue instead. (A fourth small patch points OpenCode's built-in updater at those releases.) Details: [`fork/README.md`](fork/README.md).

### Use it as a plugin with stock OpenCode instead
Everything except the branding also works inside regular OpenCode v2:
```bash
cp presets/opencode.json presets/AGENTS.md your-project/
```
Then, in `opencode.json`, set `"package"` to the absolute path of `~/tools/komainu/packages/opencode-plugin`.

## FAQ

**What about OpenCode's automations?**
OpenCode 2.4 can run prompts, shell commands and Code Mode scripts on a timer, a cron schedule or an MCP event, later and with no one watching. Komainu turns them **off** by default (`"automations": false` in `~/.config/komainu/opencode.json`). If you turn them on, every automation asks you before it is created and is never approved automatically, its command is checked against the shell rules, a session that has read untrusted content can't create one at all, and its shell commands run in the sandbox like any other.

**Isn't the model just being dumb? Good models won't fall for this.**
Prompt injection fools even the best models some of the time, and attackers only need it to work once. Komainu assumes the model can be fooled, so the protection doesn't depend on the model.

**Was the model in the demo video real?**
No, it was scripted to fall for the attack on purpose. The protections that stopped it are real Komainu code.

**How is this different from Claude Code's or Codex's sandbox?**
Those protect one tool and one vendor. Komainu works with any model in OpenCode and adds things they don't have: taint tracking, threat memory across projects, image injection checks and a security graph.

**Won't it ask for permission all the time?**
No. Normal work passes silently. It only steps in after untrusted content or for risky actions, and when it blocks something it tells you why.

**What are the limits?**
Injection detection uses pattern matching, so it can miss clever wording. That's why the sandbox and taint tracking don't rely on it. OpenCode's built-in file tools aren't sandboxed yet; that's on the [roadmap](docs/ROADMAP.md). Image text reading can miss stylised text.

**How do you stay up to date with OpenCode?**
Komainu is OpenCode plus a few small patches, and everything else is a plugin. Every OpenCode release is re-patched and tested automatically, then published as a Komainu release once a maintainer approves it, and komainu shows you the update notice the same way OpenCode does.

**Why Neo4j?**
Attacks are naturally graph-shaped: a source leads to a session, then an action, then a block. Neo4j stores that graph and shares threat memory across a team, so one person's catch protects everyone.

**Does any of my data leave my machine?**
Not by default. Neo4j is opt-in, sends only redacted audit records and never sends file contents.

**What's the benchmark?**
15 prompt-injection attacks where we assume the model fully obeys. None succeed silently: 6 are blocked and 9 need your approval. A live version runs real models against the same attacks; its first run found a bypass (fetching through the code-execution tool), now closed.

**What's next?**
Sandboxing MCP servers, detecting MCP tools that change behaviour after you trust them, checking packages before install, and larger live benchmarks across more models. See the [roadmap](docs/ROADMAP.md).

**Why the name?**
Komainu are the guardian lion-dogs at Japanese shrine gates. Nothing passes without a check.

## Troubleshooting

Start with `/testkomainu` (or `bun run selftest` in `~/tools/komainu`): it names what is wrong and how to fix it.

- **`komainu` hangs or says the service port is in use:** stock OpenCode's background server may be using the same port. Give Komainu its own: `komainu service set port 49375`.
- **No `.komainu/` folder appears in your project:** the plugin didn't load. Check `komainu debug config` and `komainu --print-logs --log-level info`.
- **Ubuntu 24.04 or newer (not WSL): the sandbox can't start** (`/testkomainu` says so, or errors mention `userns` / `setgroups`). Ubuntu restricts user namespaces by default, and the sandbox needs them. The fix the sandbox tool documents:
  ```bash
  echo 'kernel.apparmor_restrict_unprivileged_userns=0' | sudo tee /etc/sysctl.d/60-komainu-userns.conf && sudo sysctl --system
  ```
  This turns off an Ubuntu hardening setting for all programs (the alternative is an AppArmor profile that allows user namespaces for `bwrap`). Komainu won't change it for you.
- **Shell commands are refused:** the sandbox isn't working. Run `fork/install.sh` again (it sets the sandbox tool up), and make sure `srt -c "echo ok"` prints `ok`. On Linux, the sandbox also needs `bubblewrap`, `socat` and `ripgrep` from the Linux install block.
- **Neo4j won't connect:** `/komainu → Neo4j → Test connection` shows the driver's error. Aura URIs start with `neo4j+s://`; a new Aura instance can take a minute to come up. Komainu keeps working (and remembering locally) while it's unreachable.
- **Image guard says text in images isn't checked:** install `tesseract` (and ImageMagick), and make sure the sandbox works (`srt -c "echo ok"`).
- **"Plugin failed to load" / "Cannot find package":** the plugin's dependencies are missing. Run `cd ~/tools/komainu && bun install && komainu service restart`.
- **`/update` seems to hang:** it's usually still downloading; komainu shows its progress as pop-ups. To see every step, cancel and run `komainu-update` in a terminal. A stalled download gives up after 30 seconds without progress, retries, then builds from source.
- **The agent sees empty files like `komainu.json` or `.bashrc` inside the sandbox:** these are read-only placeholders the sandbox uses to protect paths that don't exist yet. They're not on your disk.

## Development

```bash
bun install
bun test
bun run typecheck
bun run bench
bun run bench/live/run.ts --model <provider/model>
```
In order: install dependencies; run the unit, plugin and (if srt and bubblewrap are present) real sandbox tests; check against the real @opencode/plugin types; run the prompt-injection benchmark; run the same attacks against a real model.

```
packages/core              security engine, image guard, security graph, threat memory, Effort Advisor, settings (no OpenCode dependency)
packages/opencode-plugin   OpenCode adapter: server hooks (index.ts), TUI panels and commands (tui.tsx), optional Neo4j sink (neo4j.ts)
fork/                      patches, build/install/update/import scripts, logo source
presets/                   default config and agent instructions
bench/injection            prompt-injection benchmark
bench/live                 live benchmark against real models
docs/                      threat model, roadmap, screenshots
```

## Sponsors

On first launch Komainu shows one optional message about ai&, a sponsor of the event where Komainu was first demoed: AI inference on GPUs in Japan, with open models behind an OpenAI-compatible API. **Connect** opens the normal connect screen; **Not now** never asks again. Nothing is sent anywhere, your model never changes, and `/komainu → Sponsors` turns sponsor messages off. Neo4j support (above) is likewise optional.

## Credits

Built on [OpenCode](https://github.com/anomalyco/opencode) (MIT) and Anthropic's [sandbox-runtime](https://github.com/anthropics/sandbox-runtime) (Apache-2.0). Not affiliated with either project.

## License

MIT
