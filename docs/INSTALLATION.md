# Run SENTINEL in VS Code

## Windows with Kali WSL

Skip this section on native Linux or if Kali is already running. In **Windows PowerShell**, use the commands below as needed. In the demonstrated setup Windows installed WSL 3.0.5 and requested a reboot before Kali could install.

| PowerShell command | Purpose |
| --- | --- |
| `wsl --list --verbose` | Check installed distributions and their WSL versions. |
| `wsl.exe --update` | Update WSL if Windows requests it. The initial prompt also accepts a key to install, or Esc or Ctrl+C to cancel before timeout. |
| `wsl.exe --list --online` | List available distribution names. |
| `wsl --install -d kali-linux` | Install Kali Rolling. If a reboot is requested, restart, list distributions again and repeat only if Kali is missing. |
| `wsl -d kali-linux` | Open the installed Linux shell. Create a UNIX user on first launch. Password input is invisible. |

In VS Code use the WSL extension to open the folder in Kali, or launch Kali in the integrated terminal. A prompt starting with `PS` is PowerShell. Run Linux commands such as `chmod` in Bash. Open the inner directory containing `install.sh` and `.vscode/tasks.json`. From the original extracted wrapper use `cd SENTINEL-IDS`. From a clone use `cd mena-SENTINEL`.

## Linux prerequisites

On a fresh Kali installation, refresh package indexes and install the tools. These two system operations require administrator access.

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-venv nodejs npm git curl build-essential util-linux
python3 --version
node --version
npm --version
git --version
```

The last four lines print versions. The recorded setup used Python 3.14.10, Node 24.22.2, npm 12.2.2 and Git 2.53.0. Minimums are Python 3.11 and Node 22.12. Use a compatible Node LTS if the distribution package is older. Bash executes the launchers, curl checks readiness and util-linux supplies flock for locking. Git handles version control. The compiler and libcap tools are needed only for the optional [capture helper](CAPTURE.md).

## Install and launch as an ordinary user

```bash
chmod +x install.sh start.sh stop.sh
bash install.sh --with-tests
bash start.sh
curl -fsS http://127.0.0.1:8000/api/health
```

1. The first command enables direct execution such as `./start.sh`. Using Bash explicitly also works when archive permissions are lost.
2. The installer creates `.venv`, installs [pinned Python packages](../requirements.txt) plus [HTTPX for testing](../requirements-test.txt), and runs npm ci against the [frontend lockfile](../frontend/package-lock.json). Registry access is required. Omit `--with-tests` for runtime only.
3. The launcher checks ports, starts the API and Vite, then polls both before printing URLs. The terminal prompt returning is normal.
4. The curl command prints the health response and reports HTTP failures. Open the [dashboard](http://127.0.0.1:5173) and [Swagger](http://127.0.0.1:8000/docs). Use `bash stop.sh` to stop this instance.

VS Code also provides **Terminal → Run Task** with SENTINEL 1 Install, 2 Start, 3 Test and 4 Stop in a Linux workspace.

## Isolated demo and troubleshooting

Stop an existing instance first. This example creates an empty temporary database and uses distinct alternate loopback ports in the supported range 1024–65535.

```bash
SENTINEL_DATABASE="$(mktemp --suffix=.sqlite3)" SENTINEL_API_PORT=8100 SENTINEL_UI_PORT=5174 bash start.sh
```

- Default storage is `sentinel.sqlite3`. Changing the database isolates a demonstration without erasing earlier records. Temporary files may persist after shutdown.
- For startup failures, inspect `.sentinel-run/api.log` and `.sentinel-run/ui.log` locally. If a port is occupied, select different ports. Keep logs out of Git.
- The demonstrated npm run blocked the esbuild 0.28.2 postinstall script. Startup still succeeded. From `frontend/`, `npm install-scripts ls` reviews blocked scripts. The npm warning mentions `npm install-scripts approve <pkg>` for a reviewed package. Approval changes trust settings. Avoid blanket approval or changing policy just to dismiss the warning.
- A connected WebSocket indicates application updates. Live packet access requires separate permission. For a denied raw socket or unreadable SSH journal, keep using simulation and consult the lab administrator. Never elevate the entire application or Python interpreter.
- Keep these local development services on loopback. Never commit databases, WAL/SHM files, credentials, raw logs, packet captures or real traffic exports. Review staged changes with `git diff --cached --stat` and `git diff --cached` before a public push.
