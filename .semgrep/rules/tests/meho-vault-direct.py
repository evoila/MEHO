# Fixtures for meho-vault-direct.yaml. "ruleid" lines must be reported,
# "ok" lines must not.
import asyncio

import hvac

from meho_backplane.connectors._shared.vault_creds import load_vault_secret_data


def direct_client(url, token):
    # ruleid: meho-vault-direct-call
    return hvac.Client(url=url, token=token)


def direct_read(client, path):
    # ruleid: meho-vault-direct-call
    return client.secrets.kv.v2.read_secret_version(path=path, mount_point="secret")


async def direct_write_in_thread(client, path, value):
    # ruleid: meho-vault-direct-call
    await asyncio.to_thread(client.secrets.kv.v2.create_or_update_secret, path=path, secret=value)


def direct_v1_list(client):
    # ruleid: meho-vault-direct-call
    return client.secrets.kv.v1.list_secrets(path="")


async def checked_read(operator, target):
    # ok: meho-vault-direct-call
    return await load_vault_secret_data(target, operator)


def other_secrets_attribute(settings):
    # ok: meho-vault-direct-call
    return settings.secrets.path
