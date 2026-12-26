# Security and privacy

Run a trusted release as a standard user. Review the source before installing. The application reads local security settings and writes private audit results. A laptop already controlled by an attacker can return misleading results. Use your organization's incident response process if you suspect compromise.

## Running from GitHub

The quick start uses uvx to build code from the public main branch. Review the source and pin a commit for reproducible use. uvx can fetch Python and build dependencies. The environment isolates packages, but it does not restrict the program's access to your files.

If Lynis is absent, Deskcheck fetches one versioned HTTPS archive from CISOfy. Before unpacking, it checks the archive against the published SHA-256 digest pinned in [portable.py](deskcheck/portable.py). It repeats the check on every cache read and extracts only required regular files under a fresh private directory. The archive stays in the selected state directory. If verification fails, Deskcheck skips the engine and withholds the combined score. Verify the source before moving a damaged archive aside. Use `--no-download` to prevent the fallback fetch or `--skip-lynis` to omit Lynis entirely.

## Data boundary

- The Deskcheck credential and SSH key permission checks use file metadata. They do not read private key material or validate account credentials. Some other files, including npm, Git, agent and MCP configuration, may contain secrets. Deskcheck parses them in memory. It stores fixed labels, outcomes, conventional path templates, numeric counts and selected local development port numbers. Keep the resulting files private.
- Deskcheck does not search repositories, read shell history, request browser cookies, contact remote MCP servers, run configured commands or upload reports during a default audit. An extension manifest check identifies broad permissions without storing extension names or IDs.
- Lynis is an independent executable. Use a trusted installation and a trusted PATH. Deskcheck launches it with an argument list, private working directory and reduced environment. It accepts completed reports with a valid version, index, positive test count and end marker. Only validated test identifiers, counts, version and index are retained. Free-form Lynis output is discarded. Standard-user coverage is limited, and a clean exit does not imply every test ran.
- The supplementary profile suppresses known upgrade, DNS and package network checks. Local processing is not a guarantee of zero network traffic from third-party software. Disconnect the host if an air gap is required. An offline audit cannot establish whether all current security patches are installed.
- A raw Lynis report and log exist briefly under a private temporary directory. Normal completion, handled timeouts and interrupts clean it up. A crash or forced termination can leave temporary data or a Lynis process marker. Review leftovers privately before removal. Normal deletion cannot guarantee physical erasure on an SSD.
- The default state directory is `~/.deskcheck`. Use local storage outside a shared or synced folder. Deskcheck requires private permissions, serializes concurrent writers and atomically replaces individual files. History is plaintext. The local machine tag separates histories and offers no anonymization guarantee. Only the latest HTML file and up to 60 runs per history are retained by the application. Backups may keep older copies.
- The HTML file embeds all retained runs for its series. It uses a script hash, escaped values, no remote assets and a content security policy that blocks connections. This limits unwanted content execution in an intact report. An adversary who can replace the file can replace its policy. Open only reports from trusted locations.

## Optional Watch and sharing modes

Watch reads SSH authentication messages and hashes the current user's authorized public key file in memory. It discards raw records, names and hashes on exit. Event times and port numbers can appear in terminal output. Treat terminal history, SSH scrollback and tmux sessions as private. A process with control of this account can interfere with monitoring.

With `--ntfy`, a random 128-bit topic is stored locally in a private file. The public ntfy.sh service and delivery providers can see alert labels and timing. Messages can be cached. The topic acts as a shared secret, and alerts have no sender authentication. Verify events locally before acting.

With `--serve`, a local listener serves one current report on a random path. With `--tunnel`, Cloudflare also processes the email address and report traffic. The email address can appear in process arguments and shell history. The pinned cloudflared client runs with an isolated configuration and automatic updates disabled. Deskcheck rechecks cached asset hashes on every use. For macOS it verifies the GitHub archive digest and the upstream executable digest separately. No tunnel starts without an exact address. The server waits for confirmation of one-address PIN protection before accepting report requests. Treat cached copies and browser history as sensitive after sharing ends.

## Reporting a problem

Use a private security report to the maintainer on the project's hosting service if available. Otherwise contact the distributor privately before disclosing a vulnerability. Provide the release version, OS family, check ID and a synthetic reproduction. Never attach an actual audit, raw log, secret, hostname or home directory listing.
