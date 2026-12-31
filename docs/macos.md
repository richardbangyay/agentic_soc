# Testing the MVP on a Mac

Works on Apple Silicon (M1 to M4) and Intel Macs. All Wazuh 4.14 images have native arm64 builds, so nothing
runs under emulation.

There are two levels. The **quick demo** needs only Python and a Claude login, and takes about 5 minutes. The
**full lab** adds Docker and a real Wazuh stack, and takes about 20 minutes the first time.

## 1. Install the tools (once)

```bash
# Homebrew, if you don't have it: https://brew.sh
brew install python@3.13 git gh anthropics/tap/ant
gh auth login                      # sign in to GitHub so you can clone the private repo
```

macOS ships Python 3.9, which is too old. Use `python3.13` as shown below.

For the full lab, also install **Docker Desktop** (https://www.docker.com/products/docker-desktop/). Then open
Docker Desktop, go to **Settings > Resources**, and set **Memory to at least 8 GB**. 10 GB is better. Wazuh's
indexer alone needs about 2 GB.

## 2. Get the code

```bash
gh repo clone richardbangyay/agentic_soc
cd agentic_soc
python3.13 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
pytest -q                          # 21 tests, no API calls; should all pass
```

## 3. Sign in to Claude

The agents call the Claude API, which is billed per use and is separate from a claude.ai subscription.

```bash
ant auth login                     # browser sign-in to your Claude Console account
# or, if you prefer an API key from https://platform.claude.com:
export ANTHROPIC_API_KEY=sk-ant-...
```

If `ant` prints a Java error, that is Apache Ant: run `which -a ant` and use Anthropic's by its full path.

If you also use Claude Code on this Mac and it warns that its `/login` is expiring, run `/login` there first.
Otherwise Claude Code can switch to this Console sign-in.

## 4. Quick demo (no Wazuh needed)

```bash
aegis check                        # confirms sign-in, credit and model access
cp .env.example .env
# edit .env: set AEGIS_DEMO=1, and pick your own console password in AEGIS_ANALYSTS=analyst:<password>
aegis demo
```

The demo runs the bundled attack scenario through the agents: an SSH brute force that succeeds, a hidden root
account, a malicious script, plus some harmless noise and a prompt-injection attempt. Each line shows what triage
decided. High-severity cases also go through the investigation and response agents. It takes a few minutes and
uses some API credit.

Then open the console:

```bash
aegis serve
```

Go to http://127.0.0.1:8080 and sign in as `analyst` with the password from `.env`. Try these:
- **Approvals:** approve or reject the actions the response agent proposed. In demo mode nothing runs on a real
  machine.
- **Cases:** open a case and ask the investigation agent a question.
- **Audit:** every agent step and every decision is listed here.

To measure triage accuracy on the labelled sample alerts, run `aegis eval`. The `unsafe_autoclose` count must be 0.

To start the demo again from scratch, run `rm aegis.db`.

## 5. Full lab with Wazuh

Make sure Docker Desktop is running, then:

```bash
./deploy/setup-lab.sh
```

The script downloads Wazuh (about 3 GB), creates certificates, starts the manager, indexer and dashboard, and
builds a Linux test machine called `web-01`. It also sets `vm.max_map_count` inside Docker Desktop's VM, which
the indexer needs.

In `.env`, set `AEGIS_DEMO=0`. Then, in three terminal tabs with the venv activated:

```bash
aegis detections deploy-test       # tab 1: load the AegisIQ rules into Wazuh and run their tests
aegis worker                       # tab 1 (after the step above): agents start processing alerts
aegis serve                        # tab 2: console at http://127.0.0.1:8080
./lab/simulate.sh                  # tab 3: safe attack on web-01 (undo with ./lab/simulate.sh cleanup)
```

Within a minute or two, cases appear in the console. When you approve a proposed action, it really runs on
`web-01`. To check it, run `docker exec aegis-lab-web01 iptables -S`.

The Wazuh dashboard is at https://localhost. Sign in as `admin` with the password `SecretPassword`. Your browser
will warn about the self-signed certificate.

## Mac gotchas

| Problem | Fix |
|---|---|
| Wazuh indexer keeps restarting | Give Docker Desktop more memory (8 GB or more). If you restarted Docker, run `./deploy/setup-lab.sh` again, because `vm.max_map_count` resets when Docker restarts. |
| `port 443 is already allocated` | Something else uses 443. Change `443:5601` in `vendor/wazuh-docker/single-node/docker-compose.yml` to `8443:5601` and use https://localhost:8443. |
| `python3: command not found` or Python 3.9 errors | Use `python3.13` from Homebrew when you create the venv. |
| `aegis: command not found` | Activate the venv with `source .venv/bin/activate`. |
| Demo stops with `Claude API error` | Run `aegis check`. It prints the API's own message and what to do. "Credit balance is too low" means the Console organization you signed in to needs credit (Settings > Billing), or sign in to another one with `ant auth login`. |
| Agents fail with an authentication error | Run `ant auth login` again, or check `ANTHROPIC_API_KEY`. |
| The Mac gets hot or slow | The full stack is heavy. Stop it with `cd vendor/wazuh-docker/single-node && docker compose down`, and `cd deploy/lab-endpoint && docker compose down`. |

## Stop and clean up

```bash
cd vendor/wazuh-docker/single-node && docker compose down       # add -v to delete Wazuh data too
cd ../../../deploy/lab-endpoint && docker compose down
```
