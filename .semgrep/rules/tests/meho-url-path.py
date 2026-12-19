# Fixtures for meho-url-path.yaml. "ruleid" lines must be reported, "ok"
# lines must not, "todoruleid" lines are known misses.
import urllib.parse
from typing import Any
from urllib.parse import quote


async def raw_values(client, params: dict[str, Any]):
    vm_id = params["vm_id"]
    # ruleid: meho-url-path-from-params
    await client.get(f"/api/vcenter/vm/{vm_id}")
    # ruleid: meho-url-path-from-params
    await client.get(f"/api/vcenter/vm/{params['vm_id']}/power")
    name = params.get("name")
    # ruleid: meho-url-path-from-params
    path = f"/repos/{name}/issues"
    await client.post(path, json={})
    # ruleid: meho-url-path-from-params
    await client.request("DELETE", f"https://api.example.test/v1/items/{name}")
    # ruleid: meho-url-path-from-params
    await client.get("/api/items/" + name)
    # ruleid: meho-url-path-from-params
    await client.get("/api/items/{}".format(name))
    # ruleid: meho-url-path-from-params
    await client.get("/api/items/{id}".format(id=name))
    # ruleid: meho-url-path-from-params
    await client.get("/api/items/%s" % name)


async def string_wrappers_are_not_a_check(client, params: dict[str, Any]):
    # str() and .strip() keep "../admin" as it is.
    trace_id = str(params["trace_id"]).strip()
    # ruleid: meho-url-path-from-params
    await client.get(f"/api/traces/{trace_id}")
    tag = params.get("tag", "").lower()
    # ruleid: meho-url-path-from-params
    await client.get(f"/api/v2/search/tag/{tag}/values")
    # ruleid: meho-url-path-from-params
    await client.get(f"/api/traces/{str(params['trace_id'])}")


class Connector:
    # The real shape: the URL is one argument of a helper, over several lines.
    async def label_values(self, operator, target, params: dict[str, Any]) -> dict[str, Any]:
        name = str(params["name"])
        return await self._loki_get(
            operator,
            target,
            # ruleid: meho-url-path-from-params
            f"/loki/api/v1/label/{name}/values",
            params=None,
            tenant=params.get("tenant"),
        )

    async def label_values_quoted(self, operator, target, params: dict[str, Any]) -> dict[str, Any]:
        name = quote(str(params["name"]), safe="")
        return await self._loki_get(
            operator,
            target,
            # ok: meho-url-path-from-params
            f"/loki/api/v1/label/{name}/values",
            params=None,
            tenant=params.get("tenant"),
        )


async def checked_values(client, params: dict[str, Any], config):
    # ok: meho-url-path-from-params
    await client.get(f"/api/vcenter/vm/{quote(params['vm_id'], safe='')}")
    vswitch_id = int(params["vswitch_id"])
    # ok: meho-url-path-from-params
    await client.get(f"/vswitch/{vswitch_id}")
    mount = path_param(params, "mount", MOUNT, default="approle")
    # ok: meho-url-path-from-params
    await client.get(f"/v1/auth/{mount}/role")
    # ok: meho-url-path-from-params
    await client.get(f"/subscriptions/{config.subscription_id}/resourceGroups")
    # ok: meho-url-path-from-params
    await client.get("/api/items/" + quote(params["id"], safe=""))
    # A fixed path with the value in the query string: the client encodes it.
    # ok: meho-url-path-from-params
    await client.get("/api/items", params={"name": params.get("name")})


def messages_are_not_urls(params: dict[str, Any]):
    owner = params.get("owner")
    # ok: meho-url-path-from-params
    message = f"{owner} has no repository"
    # A sentence that names a path has a space in it.
    # ok: meho-url-path-from-params
    sentence = f"/repos/{owner}/issues is refused by GitHub"
    # ok: meho-url-path-from-params
    empty = f"/"
    return message, sentence, empty


async def empty_params(client):
    params: dict[str, Any] = {}
    # A value read from empty params is still a value from the caller.
    # ruleid: meho-url-path-from-params
    await client.get(f"/api/items/{params.get('id', '')}")


async def str_of_a_variable(client, params: dict[str, Any]):
    vm_id = params["vm_id"]
    # str() keeps "../admin" as it is, also on a variable.
    # ruleid: meho-url-path-from-params
    await client.get(f"/api/vcenter/vm/{str(vm_id)}")
    host = vm_id.lower()
    # ruleid: meho-url-path-from-params
    await client.get(f"/api/vcenter/host/{host}")


async def quote_keeps_slashes(client, params: dict[str, Any]):
    # quote() with no safe= keeps "/", so "../../admin" stays as it is.
    # ruleid: meho-url-path-from-params
    await client.get(f"/api/items/{quote(params['id'])}")
    # ruleid: meho-url-path-from-params
    await client.get("/api/items/" + urllib.parse.quote(params["id"]))
    item_id = params["id"]
    # ruleid: meho-url-path-from-params
    await client.get(f"/api/items/{quote(item_id)}")
    quoted = quote(str(item_id))
    # ruleid: meho-url-path-from-params
    await client.get(f"/api/items/{quoted}")
    # safe="" also turns "/" into %2F.
    # ok: meho-url-path-from-params
    await client.get(f"/api/items/{quote(params['id'], safe='')}")
    # ok: meho-url-path-from-params
    await client.get(f"/api/items/{urllib.parse.quote(item_id, '')}")
    # ok: meho-url-path-from-params
    await client.get(f"/api/items/{quote(item_id, safe='')}")
    # A fixed value in quote() is not from the caller.
    # ok: meho-url-path-from-params
    await client.get(f"/api/items/{quote('a b')}")


async def other_f_string_prefixes(client, params: dict[str, Any]):
    name = params["name"]
    # ruleid: meho-url-path-from-params
    await client.get(rf"/api/items/{name}")
    # ruleid: meho-url-path-from-params
    await client.get(F"/api/items/{name}")
    # ok: meho-url-path-from-params
    await client.get(rf"/api/items/{quote(name, safe='')}")
