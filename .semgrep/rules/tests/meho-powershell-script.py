# Fixtures for meho-powershell-script.yaml. "ruleid" lines must be reported,
# "ok" lines must not.
from meho_backplane.connectors._shared.pwsh import encode_pwsh_command, ps_single_quote, pwsh_run

_MODES = {"shutdown": "", "turnoff": "-TurnOff"}


async def raw_value_in_script(connector, target, params, operator):
    # ruleid: meho-powershell-script-from-params
    await pwsh_run(connector, target, f"Get-ADUser -Identity {params['identity']}", operator=operator)


async def raw_value_in_double_quotes(connector, target, params):
    name = params.get("name")
    script = 'Get-Service -Name "' + name + '" | ConvertTo-Json'
    # ruleid: meho-powershell-script-from-params
    await pwsh_run(connector, target, script)


async def raw_value_as_keyword(connector, target, params):
    script = "Get-VM -Name {}".format(params["vm_name"])
    # ruleid: meho-powershell-script-from-params
    await pwsh_run(connector, target, script=script)


def raw_value_encoded(params):
    # ruleid: meho-powershell-script-from-params
    return encode_pwsh_command(f"Stop-VM -Name {params['vm_name']}")


async def quoted_value(connector, target, params, operator):
    vm_name = params["vm_name"]
    script = f"Start-VM -Name {ps_single_quote(vm_name)} -Passthru | ConvertTo-Json"
    # ok: meho-powershell-script-from-params
    await pwsh_run(connector, target, script, operator=operator)


async def value_from_fixed_table(connector, target, params):
    mode = params.get("mode", "shutdown")
    if mode not in _MODES:
        raise ValueError("unknown mode")
    switch = _MODES[mode]
    # ok: meho-powershell-script-from-params
    await pwsh_run(connector, target, f"Stop-VM -Name 'x' {switch} -Force")


async def checked_number(connector, target, params):
    disk = params["disk_number"]
    if not isinstance(disk, int) or isinstance(disk, bool) or disk < 0:
        raise ValueError("disk_number must be a non-negative integer")
    # ok: meho-powershell-script-from-params
    await pwsh_run(connector, target, f"Get-Disk -Number {disk} | ConvertTo-Json")


async def secret_on_stdin(connector, target, params):
    # ok: meho-powershell-script-from-params
    await pwsh_run(connector, target, "$p = $input | ConvertTo-SecureString", stdin=params["password"])


async def no_params(connector, target):
    # ok: meho-powershell-script-from-params
    await pwsh_run(connector, target, "Get-Service | ConvertTo-Json")
