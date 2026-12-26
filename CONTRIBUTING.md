# Development

The command uses the Python standard library. The release builder includes approved project paths only. Keep real reports and local test data outside version control.

## Test from the project root

```sh
python3 -m unittest discover -s tests -v
python3 scripts/build.py
python3 -I dist/Deskcheck-0.3.0.zip --demo --state-dir ./build/example
```

The sample command should report 84 overall and 78 for Lynis, with no host audit. Open `build/example/example/report.html` to inspect it. The latest example contains two high-priority failures, six reviews and three changes. The 60-run history limit is tested separately.

### Optional browser regression

```sh
uv run --no-project --with playwright python -m playwright install chromium
uv run --no-project --with playwright python scripts/browser_test.py build/example/example/report.html
```

Set `CHROMIUM_PATH` to use an existing Chromium executable. The test exercises the chart, keyboard navigation, history comparisons, search, filters, expanded fixes, the score explanation, printing, nine viewport widths and absence of network requests.

### Native smoke test

Install Lynis as described in the README. Run the ZIP on a disposable macOS or Ubuntu machine as a normal user. Repeat the audit to test persistence. Expect a positive Lynis test count and a populated index. Restrictive environments may leave the combined score unavailable.

The GitHub Actions workflow runs synthetic tests on macOS and Ubuntu for pushes and pull requests. A push to the upstream main branch runs the README uvx command on both platforms with isolated home directories and checks that the pinned Lynis archive, score and report were created. Manual dispatch also runs the system installation of Lynis on ephemeral runners with an isolated home directory. No audit results are attached. Only dispatch this job on a trusted branch.

## Extending checks

Return a stable rule ID, a priority, a consequence, a specific action and a verification step. Never store raw command output, credentials, arbitrary paths or user-controlled HTML. Include a synthetic pass, failure and unavailable case where applicable. Use unscored review for ambiguous findings. Keep missing information distinct from success. Bump the history schema for incompatible changes.

## Release checks for 0.1.0

The initial verification used Debian 13 with Python 3.12 and 3.13, synthetic macOS command output, a Chromium browser and the Ubuntu 24.04 and 26.04 Lynis packages (3.0.9 and 3.1.6) in isolated directories. These packages ran 209 and 214 tests respectively on the Debian host. Those numbers describe the test environment only. The [native workflow for v0.1.0](https://github.com/ejoliet/deskcheck/actions/runs/51986312398) subsequently passed on macOS and Ubuntu 24.04. Each platform ran the 27 tests on Python 3.10 and 3.13, plus a live Lynis smoke test with an isolated home directory. These checks cover GitHub-hosted runners. Local policies and application configurations vary.
