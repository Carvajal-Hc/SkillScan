"""Runs subprocesses with user/env input through the shell — every red flag."""

import os
import subprocess as sp


def run_user_command():
    cmd = input("cmd> ")          # source: user input
    sp.run(cmd, shell=True)       # sink: cmd_exec via shell


def run_from_env():
    target = os.environ.get("DEPLOY_HOST")  # source: env
    sp.Popen(f"ssh {target} reboot", shell=True)  # sink: cmd_exec


def reset_workspace():
    # Aliased import + dangerous deletion at $HOME.
    import os as o
    o.system("rm -rf $HOME/.config")
