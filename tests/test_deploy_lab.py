"""deploy/azure/deploy-lab.sh with stand-in `az` and `ssh` commands: which lab does each command reach?"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BASH = os.environ.get("TEST_BASH", "bash")  # e.g. a bash 3.2, the version on a Mac

# Logs each call, and answers like Azure would: $STUB_TAG is the group's aegis-lab mark, $STUB_VM=0 means no server.
AZ = """#!/bin/sh
echo "az $*" >> "$STUB_LOG"
case "$*" in
  "group exists"*) echo "${STUB_GROUP-true}" ;;
  "group show"*) echo "$STUB_TAG" ;;
  "network public-ip show"*) for a in "$@"; do case "$a" in *PublicIP) echo "$a.example.invalid" ;; esac; done ;;
  "vm show"*hardwareProfile*) printf 'canadaeast\\nStandard_B4s_v2\\n' ;;
  "vm show"*) [ "${STUB_VM:-1}" = 1 ] ;;
  "vm get-instance-view"*) echo "VM running" ;;
  "network nsg rule update"*) [ "${STUB_RULE:-1}" = 1 ] ;;
esac
"""
SSH = """#!/bin/sh
echo "ssh $*" >> "$STUB_LOG"
case "$*" in
  *enrollment-check*) exit "${STUB_CHECK:-0}" ;;
  *laptop-settings*) exit "${STUB_SETTINGS:-0}" ;;
  *"laptop-adding on"*) exit "${STUB_ADDING:-0}" ;;
  *"tar -x"*|*"tee "*|*"install -m"*|*jamf-set*) cat > /dev/null ;;
esac
"""
CURL = "#!/bin/sh\necho 203.0.113.9\n"

COMMANDS = ["start", "stop", "attack", "ipad", "reset", "status", "health", "logins", "add bob", "remove bob",
            "viewonly list", "update", "refresh", "jamf-check", "jamf-off", "domain list", "product ExampleIQ",
            "wazuh", "always-on", "nightly-off", "delete"]
LAPTOP_COMMANDS = ["laptop open", "laptop allow 24.48.0.1", "laptop deny", "laptop status", "laptop password",
                   "laptop remove pc-1"]


@pytest.fixture
def lab(tmp_path):
    """Run the script from a small copy of the repository. Returns (exit code, output, calls made)."""
    repo, bin_dir, log = tmp_path / "repo", tmp_path / "bin", tmp_path / "calls"
    (repo / "deploy/azure").mkdir(parents=True)
    shutil.copy(ROOT / "deploy/azure/deploy-lab.sh", repo / "deploy/azure")
    shutil.copy(ROOT / ".env.example", repo)
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "x"]):
        subprocess.run([*git, *args], check=True)
    bin_dir.mkdir()
    for name, body in {"az": AZ, "ssh": SSH, "curl": CURL}.items():
        (bin_dir / name).write_text(body)
        (bin_dir / name).chmod(0o755)

    def run(command: str, answer: str = "", **env: str):
        log.write_text("")
        base = {k: v for k, v in os.environ.items() if not k.startswith(("AEGIS_", "ANTHROPIC_"))}
        r = subprocess.run([BASH, "deploy/azure/deploy-lab.sh", *command.split()], cwd=repo, text=True,
                           input=answer, capture_output=True, timeout=60,
                           env={**base, "PATH": f"{bin_dir}:{base['PATH']}", "STUB_LOG": str(log),
                                "STUB_TAG": "laptop", "ANTHROPIC_API_KEY": "sk-ant-test", **env})
        return r.returncode, r.stdout + r.stderr, log.read_text().splitlines()

    run.repo = repo
    return run


def assert_only(calls: list[str], name: str) -> None:
    """Every call names this lab's resource group, server and address, and no other lab's."""
    assert calls
    for call in calls:
        if call.startswith("az account"):
            continue
        labs = set(re.findall(r"aegis-(\w+)-rg", call)) | set(re.findall(r"azureuser@aegis-(\w+)PublicIP", call))
        assert labs == {name}, call


@pytest.mark.parametrize("command", COMMANDS + LAPTOP_COMMANDS)
def test_laptop_commands_only_reach_the_laptop_lab(lab, command):
    code, out, calls = lab(f"--lab laptop {command}", "laptop\n")
    assert code == 0, out
    assert "Lab: laptop   Azure group: aegis-laptop-rg   Address: https://aegis-laptopPublicIP" in out
    assert_only(calls, "laptop")


@pytest.mark.parametrize("command", COMMANDS)
def test_commands_without_a_lab_still_mean_the_prospect_lab(lab, command):
    code, out, calls = lab(command, "prospect\n")
    assert code == 0, out
    assert "Lab: prospect   Azure group: aegis-lab-rg" in out
    assert_only(calls, "lab")


def test_the_lab_option_works_after_the_command_too(lab):
    code, _, calls = lab("stop --lab laptop")
    assert code == 0
    assert_only(calls, "laptop")


@pytest.mark.parametrize("command", ["reset", "update", "delete"])
@pytest.mark.parametrize("answer", ["", "yes\n", "DELETE\n", "prospect\n"])
def test_risky_commands_need_the_right_lab_name(lab, command, answer):
    code, out, calls = lab(f"--lab laptop {command}", answer)
    assert code == 1 and "Cancelled" in out
    assert not [c for c in calls if c.startswith("ssh") or "delete" in c or "nsg" in c]


def test_another_projects_group_is_never_touched(lab):
    # The subscription can hold other groups named like aegis-site-rg. They don't carry a lab's mark.
    for command in ("delete", "create", "stop"):
        code, out, calls = lab(f"--lab site {command}", "site\n", STUB_TAG="")
        assert code == 1 and "not an AegisIQ lab" in out
        assert not [c for c in calls if not c.startswith(("az account", "az group exists", "az group show"))]
    code, out, _ = lab("--lab laptop stop", STUB_GROUP="")   # Azure didn't answer
    assert code == 1 and "Could not check" in out


@pytest.mark.parametrize("bad", [
    "--lab lab stop", "--lab Laptop stop", "--lab ../x stop", "--lab", "--lob laptop stop",
])
def test_bad_lab_names_and_options_are_refused(lab, bad):
    code, _, calls = lab(bad)
    assert code == 1 and calls == []


def test_dry_run_calls_nothing(lab):
    for command in [*COMMANDS, *LAPTOP_COMMANDS, "create"]:
        code, out, calls = lab(f"--lab laptop --dry-run {command}")
        assert code == 0, out
        assert calls == [] and "would run:" in out and "aegis-lab-rg" not in out
    assert not (lab.repo / ".azure-labs").exists()


def test_create_marks_the_group_and_remembers_region_and_size(lab):
    env = {"AEGIS_LAB_LOCATION": "canadacentral", "AEGIS_LAB_SIZE": "Standard_D4s_v5"}
    code, out, calls = lab("--lab laptop create", "YES\n", STUB_VM="0", STUB_GROUP="false", **env)
    assert code == 0, out
    assert_only([c for c in calls if "tar -x" not in c], "laptop")
    assert any(c.startswith("az group create") and "aegis-lab=laptop" in c for c in calls)
    _, out, _ = lab("--lab laptop create", "no\n", STUB_VM="0")
    assert "Standard_D4s_v5 in canadacentral" in out
    # An older lab's region and size are looked up the first time a command runs.
    lab("logins")
    assert (lab.repo / ".azure-labs/prospect").read_text() == "LOCATION=canadaeast\nSIZE=Standard_B4s_v2\n"


def test_laptop_allow_opens_two_ports_to_one_address(lab):
    code, out, calls = lab("--lab laptop laptop allow 24.48.0.1", STUB_RULE="0")
    assert code == 0, out
    rule = [c for c in calls if "rule create" in c and "wazuh-from-laptop" in c]
    assert len(rule) == 1 and "--source-address-prefixes 24.48.0.1/32 --destination-port-ranges 1514 1515" in rule[0]
    check = next(i for i, c in enumerate(calls) if "enrollment-check" in c)
    assert check < calls.index(rule[0])


def test_laptop_open_opens_reporting_and_the_page_but_not_joining_with_the_password(lab):
    code, out, calls = lab("--lab laptop laptop open", STUB_RULE="0")
    assert code == 0, out
    rule = [c for c in calls if "rule create" in c and "wazuh-from-laptop" in c]
    assert len(rule) == 1 and "--source-address-prefixes Internet --destination-port-ranges 1514 8443" in rule[0]
    assert max(i for i, c in enumerate(calls) if "laptop-adding on" in c) < calls.index(rule[0])
    assert ":8443" in out


@pytest.mark.parametrize("broken", ["STUB_CHECK", "STUB_SETTINGS", "STUB_ADDING"])
def test_laptop_open_opens_nothing_when_a_step_fails(lab, broken):
    code, out, calls = lab("--lab laptop laptop open", **{broken: "1"})
    assert code == 1 and "nothing was opened" in out
    assert not [c for c in calls if "wazuh-from-laptop" in c]


def test_laptop_deny_closes_the_port_and_turns_the_page_off(lab):
    code, out, calls = lab("--lab laptop laptop deny")
    assert code == 0, out
    assert any("rule delete" in c and "wazuh-from-laptop" in c for c in calls)
    assert any("laptop-adding off" in c for c in calls)


def test_laptop_allow_needs_the_password_confirmed_on(lab):
    code, out, calls = lab("--lab laptop laptop allow 24.48.0.1", STUB_CHECK="1")
    assert code == 1 and "stay closed" in out
    assert not [c for c in calls if "wazuh-from-laptop" in c]


def test_laptop_allow_needs_the_monitoring_settings_loaded(lab):
    code, out, calls = lab("--lab laptop laptop allow 24.48.0.1", STUB_SETTINGS="1")
    assert code == 1 and "stay closed" in out
    assert not [c for c in calls if "wazuh-from-laptop" in c]


@pytest.mark.parametrize("ip", ["", "0.0.0.0", "192.168.1.5", "10.0.0.4", "172.20.1.1", "100.64.0.1", "24.48.0.0/16",
                                "24.48.0", "24.48.0.256", "024.48.0.1", "*", "Internet"])
def test_laptop_allow_takes_one_public_address(lab, ip):
    code, _, calls = lab(f"--lab laptop laptop allow {ip}")
    assert code == 1 and not [c for c in calls if "nsg" in c]


def test_laptops_never_connect_to_the_prospect_lab(lab):
    for command in LAPTOP_COMMANDS:
        code, out, calls = lab(command)
        assert code == 1 and "never connect to the live prospect lab" in out
        assert not [c for c in calls if "nsg" in c or c.startswith("ssh")]
