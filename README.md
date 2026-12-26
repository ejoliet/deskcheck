# Deskcheck

[Download Deskcheck 0.1.0](https://github.com/ejoliet/deskcheck/releases/download/v0.1.0/Deskcheck-0.1.0.zip) · [Sample HTML report](https://github.com/ejoliet/deskcheck/releases/download/v0.1.0/Deskcheck-demo.html) · [SHA-256 checksums](https://github.com/ejoliet/deskcheck/releases/download/v0.1.0/SHA256SUMS.txt) · [Test results](https://github.com/ejoliet/deskcheck/actions/runs/51986312398)

Run a local workstation audit on macOS or Ubuntu. The report combines the [Lynis hardening index](https://linux-audit.com/lynis/lynis-hardening-index/) with 30 local checks per platform. Open a finding for its scope, suggested fix and verification step. Rerun after a change to see what improved.

Run as your usual account. Running with sudo would inspect the wrong home directory. Deskcheck refuses a root audit and never applies fixes. On a managed device, follow your organization's software and configuration policy.

## Run the ZIP directly

Use Python 3.11 or newer for all checks. Python 3.9 and 3.10 can run the audit but cannot parse Codex TOML settings. Deskcheck uses the Python standard library. Install Lynis separately from your package manager.

| Platform | One-time installation |
| --- | --- |
| macOS with Homebrew | `brew install python lynis` |
| Ubuntu | `sudo apt update && sudo apt install python3 lynis` |

From the directory containing the release, run one command on either platform.

```sh
python3 -I Deskcheck-0.1.0.zip --open
```

Python runs the ZIP without extraction. The `-I` flag isolates Python from user site packages and Python environment overrides. If Safari already extracted it, open a terminal in the folder containing this README and use `python3 -I . --open`.

The final terminal line prints the report path. The default is `~/.deskcheck/report.html`. Omit `--open` when running over a remote shell. Copy the report only to a trusted location. Every report embeds up to 60 audits.

### Optional installation from source

From the extracted project root, run `uv tool install .` and then `deskcheck --open`. This installs the local checkout. There is no need to look up a package by name. If necessary, run `uv tool update-shell` and start a new shell. Lynis remains a separate prerequisite.

Try `python3 -I . --demo --open` to view eight synthetic audits without running Lynis or inspecting the laptop. The demo writes only to the separate `example/` subdirectory.

| Option | Behavior |
| --- | --- |
| `--open` | Ask the default browser to open the generated HTML file |
| `--state-dir PATH` | Select a private, user-owned output directory. Choose a different path for each device if home directories are shared |
| `--timeout 600` | Allow Lynis up to 600 seconds. Default 300, range 1–3600 |
| `--skip-lynis` | Run local checks only. The combined score stays blank |
| `--demo` | Build an isolated example. Leaves real audit history alone |
| `--version`, `--help` | Print version or usage |

Exit code 0 means the report has a score or is a demo. It can still contain serious findings. Code 2 means an incomplete audit produced a report, or the arguments were invalid. Code 1 means the operation stopped. Code 130 indicates an interrupt.

## Read the results

Start in **Action plan**. Review failures first. Expand a row to see why it matters and how to verify a fix. A review item needs context. For example, a development server can intentionally listen beyond loopback. Unknown means the tool could not evaluate the setting. Absent means no matching item was found in the inspected locations. Neither proves a device is safe.

**All checks** includes local results and grouped Lynis warnings and suggestions. The Lynis test count covers the upstream audit. Deskcheck does not infer a pass for every Lynis test that emitted no warning. For an unmapped ID, use a separate local `lynis audit system` to inspect the original finding. Its raw output can contain sensitive details and the default profile may differ.

**Changes** compares the selected audit with its immediate predecessor. A missing Lynis warning is marked unreported because the test may have been skipped. Select a point on the chart or choose an audit date to inspect the earlier report. Points are spaced by run, regardless of elapsed time. Switching between Overall, Lynis and Local separates the two contributions.

## Score

Treat the score as a configuration baseline for one machine. It cannot diagnose a compromise, establish compliance or estimate the probability of an attack. Prioritize confirmed risks even when the score is high.

1. Local rules carry 5 points for high priority, 3 for medium and 1 for low. A passing scored check earns its weight. Failed and unknown scored checks earn zero. Advisory rules, absent checks and individual Lynis findings contribute no local weight.
2. Local coverage equals the measured share of applicable weight. Deskcheck withholds the combined score below 75% coverage, when there are no scored checks or when the Lynis result is incomplete.
3. The combined score is the rounded mean of the Lynis index and the unrounded local percentage. For example, 45 earned points out of 60 and a Lynis index of 81 produce 78.

The weights and 75% threshold are project choices. Some system controls overlap with Lynis. Coverage and applicable rules can change as you install software. The report suppresses the score delta when the OS label, Lynis version, test count or weighted local coverage set changes. Different Lynis tests can have the same count.

## Scope

| Area | What Deskcheck inspects |
| --- | --- |
| Credentials | File owner and mode on common Amazon Web Services, GitHub CLI, Stripe CLI, Cloudflare Wrangler, Kubernetes, Docker and netrc files. Nonempty conventional Git credential files are flagged for review |
| Secure Shell (SSH) | Directory and likely private key file permissions, agent forwarding and host verification directives in the user config. No private key contents or passphrase tests |
| Developer settings | Shell startup file ownership and write permissions, npm registry settings, Git certificate checks and pip trust exceptions |
| AI tools | User-level Codex sandbox and Claude Code permission defaults. Model Context Protocol (MCP) files for Cursor, Claude, Codex and Visual Studio Code. Checks write permissions, unpinned npx, bunx and uvx launch arguments and external HTTP URLs |
| Browsers | Broad host patterns in the Default Chrome and Chromium profile's installed manifests. Versions and inactive extensions can appear. Review actual grants in the browser |
| Network and containers | Wildcard listeners on 13 common development ports and world-writable default Docker socket. Reads local socket tables or lsof output. No connections to services, container inspection or remote scanning |
| macOS | FileVault, System Integrity Protection, Gatekeeper and application firewall |
| Ubuntu | AppArmor service, automatic upgrade configuration, root device encryption evidence and Uncomplicated Firewall startup preference. Startup preferences alone cannot establish the live firewall policy |

The exact locations and ports are in [probes.py](deskcheck/probes.py). Deskcheck uses conventional user paths. Custom paths, environment overrides, filesystem access lists, additional profiles, project configuration and effective organization policies may differ. The settings checks do not execute configuration content. JSON comments, links, unsupported syntax and files larger than 1 MiB may produce unknown results. Confirm actual runtime behavior before changing settings.

## Local data

Deskcheck writes owner-only history and a standalone report. No account, remote dashboard, background agent, package lookup or report upload is required. Lynis runs as an external executable with a restricted environment and a temporary report directory. The bundled profile requests that Lynis skip plugins, upgrade checks and selected DNS and package checks. This is not a network sandbox. Installed Lynis versions, system profiles and OS utilities can perform their own network activity. See [SECURITY.md](SECURITY.md).

Histories use a local filename derived from the OS family, hostname, user ID and schema version. Renaming a laptop starts another series. The latest HTML report replaces the previous one. Save an old copy privately if needed. To reset, move the state directory to a private backup while no audit is running. A corrupt history stops the run to protect prior data.

## Verification and license

See [CONTRIBUTING.md](CONTRIBUTING.md) for tests, packaging and the native test matrix.

Deskcheck is released under the [MIT license](LICENSE). [Lynis](https://github.com/CISOfy/lynis) is a separate program distributed under its own license. It is invoked by command and is not bundled in this archive.
