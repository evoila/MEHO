# Fixtures for meho-shell-command.yaml. "ruleid" lines must be reported,
# "ok" lines must not.
import asyncio
import os
import shlex
import subprocess


def run_with_shell(name):
    # ruleid: meho-shell-command
    subprocess.run(f"ls {name}", shell=True)
    # ruleid: meho-shell-command
    subprocess.check_output("uptime", shell=True)
    # ruleid: meho-shell-command
    os.system("ls " + name)
    # ruleid: meho-shell-command
    os.popen(name)


async def run_async_shell(name):
    # ruleid: meho-shell-command
    await asyncio.create_subprocess_shell(name)


async def run_with_list(name):
    # ok: meho-shell-command
    subprocess.run(["ls", name], check=True)
    # ok: meho-shell-command
    subprocess.run(["ls", name], shell=False)
    # ok: meho-shell-command
    await asyncio.create_subprocess_exec("ls", name)
    # ok: meho-shell-command
    os.getpid()


async def ssh_raw_value(connector, target, params, operator):
    # ruleid: meho-ssh-command-from-params
    await connector._run_command(target, f"cat {params['path']}", operator=operator)


async def ssh_value_through_variable(connector, target, params, operator):
    zone = params.get("zone", "")
    cmd = "rndc reload " + zone
    # ruleid: meho-ssh-command-from-params
    await connector._run_command(target, cmd, operator=operator)


async def ssh_value_through_format(self, target, params):
    # ruleid: meho-ssh-command-from-params
    await self._run_command(target, "ping -c 1 {}".format(params["host"]))


async def ssh_quoted_value(connector, target, params, operator):
    path = shlex.quote(params["path"])
    # ok: meho-ssh-command-from-params
    await connector._run_command(target, f"cat {path}", operator=operator)


async def ssh_number_value(connector, target, params, operator):
    count = int(params.get("count", 1))
    # ok: meho-ssh-command-from-params
    await connector._run_command(target, f"ping -c {count} host", operator=operator)


async def ssh_fixed_command(connector, target, params, operator):
    del params
    # ok: meho-ssh-command-from-params
    await connector._run_command(target, "uptime", operator=operator)


async def ssh_empty_params(connector, target, operator):
    params = {}
    name = shlex.join([params.get("name", "")])
    # ok: meho-ssh-command-from-params
    await connector._run_command(target, f"id {name}", operator=operator)


async def ssh_value_through_keyword_format(connector, target, params):
    cmd = "dig {name}".format(name=params["name"])
    # ruleid: meho-ssh-command-from-params
    await connector._run_command(target, cmd)


async def ssh_value_through_join(connector, target, params):
    # ruleid: meho-ssh-command-from-params
    await connector._run_command(target, " ".join(["ls", params["dir"]]))


async def ssh_value_from_fixed_list(connector, target, params):
    action = params.get("action", "")
    if action not in ("start", "stop"):
        raise ValueError("action must be start or stop")
    # ok: meho-ssh-command-from-params
    await connector._run_command(target, f"systemctl {action} named")


async def ssh_value_checked_without_raise(connector, target, params):
    action = params.get("action", "")
    if action not in ("start", "stop"):
        action = "start " + action
    # ruleid: meho-ssh-command-from-params
    await connector._run_command(target, f"systemctl {action} named")
