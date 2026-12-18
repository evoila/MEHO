# Fixtures for meho-unbounded-read.yaml. "ruleid" lines must be reported,
# "ok" lines must not.
import bz2
import gzip
import io
import lzma
import shutil
import tarfile
import zipfile
import zlib
from pathlib import Path
from typing import Annotated

import yaml
from fastapi import APIRouter, Body, Form, Query
from pydantic import BaseModel, Field

router = APIRouter()
_MAX = 1024


# --- meho-limit-without-max ---------------------------------------------


# ruleid: meho-limit-without-max
@router.get("/api/v1/items")
async def list_items(
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1),
): ...


# ruleid: meho-limit-without-max
async def list_annotated(limit: Annotated[int, Query(ge=1)] = 50): ...


# ruleid: meho-limit-without-max
async def list_form(page_size: int = Form(default=20)): ...


# ruleid: meho-limit-without-max
async def list_body(max_results: int | None = Body(default=None)): ...


# ok: meho-limit-without-max
@router.get("/api/v1/items/bounded")
async def list_bounded(
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
): ...


# ok: meho-limit-without-max
async def list_annotated_bounded(limit: Annotated[int, Query(ge=1, le=200)] = 50): ...


# ok: meho-limit-without-max
async def list_lt(limit: int = Query(default=10, lt=51)): ...


# A parameter that is not a page size is not checked.
# ok: meho-limit-without-max
async def list_offset(offset: int = Query(default=0, ge=0)): ...


# A plain default on a service function is not checked; its caller bounds it.
# ok: meho-limit-without-max
def service_list(limit: int = 100): ...


class SearchRequest(BaseModel):
    # ruleid: meho-limit-without-max
    limit: int = Field(default=10, ge=1)
    # ruleid: meho-limit-without-max
    top_k: Annotated[int, Field(ge=1)] = 10
    # ruleid: meho-limit-without-max
    per_page: int | None = Field(default=None)
    # ok: meho-limit-without-max
    page_size: int = Field(default=10, ge=1, le=50)
    # ok: meho-limit-without-max
    max_rows: Annotated[int, Field(ge=1, le=500)] = 20
    # ok: meho-limit-without-max
    query: str = Field(default="", max_length=200)


# --- meho-yaml-read-unbounded -------------------------------------------


def yaml_whole_reads(path: Path, resp, stream):
    # ruleid: meho-yaml-read-unbounded
    yaml.safe_load(path.read_text(encoding="utf-8"))
    # ruleid: meho-yaml-read-unbounded
    yaml.safe_load(resp.text)
    raw = resp.content
    # ruleid: meho-yaml-read-unbounded
    yaml.safe_load(raw)
    # ruleid: meho-yaml-read-unbounded
    list(yaml.safe_load_all(stream.read()))
    with open(path) as handle:
        # ruleid: meho-yaml-read-unbounded
        yaml.safe_load(handle)


async def yaml_whole_uploads(request, upload):
    # ruleid: meho-yaml-read-unbounded
    yaml.safe_load(await request.body())
    text = (await upload.read()).decode()
    # ruleid: meho-yaml-read-unbounded
    load_yaml_no_alias(text)


def yaml_bounded_reads(resp, stream, text: str):
    # ok: meho-yaml-read-unbounded
    yaml.safe_load(text)
    # ok: meho-yaml-read-unbounded
    yaml.safe_load(stream.read(_MAX + 1))
    # ok: meho-yaml-read-unbounded
    yaml.safe_load("")
    # ok: meho-yaml-read-unbounded
    yaml.safe_load(read_capped_text(resp, _MAX))
    raw = resp.text
    if len(raw) > _MAX:
        raise ValueError("the YAML text is too large")
    # ok: meho-yaml-read-unbounded
    yaml.safe_load(raw)


def yaml_other_upper_bounds(resp, upload_text: str):
    raw = resp.text
    if len(raw) >= _MAX:
        raise ValueError("the YAML text is too large")
    # ok: meho-yaml-read-unbounded
    yaml.safe_load(raw)
    body = resp.text
    if _MAX < len(body.encode("utf-8")) or _MAX < len(body):
        raise ValueError("the YAML text is too large")
    # ok: meho-yaml-read-unbounded
    yaml.safe_load(body)


def yaml_check_for_empty_is_not_a_cap(resp):
    raw = resp.text
    if len(raw) == 0:
        raise ValueError("empty")
    # ruleid: meho-yaml-read-unbounded
    yaml.safe_load(raw)
    short = resp.content
    if len(short) < 10:
        raise ValueError("too short")
    # ruleid: meho-yaml-read-unbounded
    yaml.safe_load(short)
    text = resp.text
    if not len(text):
        raise ValueError("empty")
    # ruleid: meho-yaml-read-unbounded
    yaml.safe_load(text)


def yaml_check_that_does_not_raise(resp):
    raw = resp.text
    if len(raw) > _MAX:
        print("large")
    # ruleid: meho-yaml-read-unbounded
    yaml.safe_load(raw)


# --- meho-archive-read-unbounded ----------------------------------------


def archive_unbounded(data: bytes, path):
    # ruleid: meho-archive-read-unbounded
    gzip.decompress(data)
    # ruleid: meho-archive-read-unbounded
    zlib.decompress(data)
    # ruleid: meho-archive-read-unbounded
    bz2.decompress(data)
    # ruleid: meho-archive-read-unbounded
    lzma.decompress(b"")
    # ruleid: meho-archive-read-unbounded
    zlib.decompressobj().decompress(data)
    inflater = zlib.decompressobj(-zlib.MAX_WBITS)
    # ruleid: meho-archive-read-unbounded
    inflater.decompress(data)
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
        # ruleid: meho-archive-read-unbounded
        stream.read()
    with gzip.open(path) as stream:
        # ruleid: meho-archive-read-unbounded
        stream.read(-1)
    # ruleid: meho-archive-read-unbounded
    shutil.unpack_archive(path, "/tmp/out")
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        # ruleid: meho-archive-read-unbounded
        archive.extractall("/tmp/out", filter="data")
        # ruleid: meho-archive-read-unbounded
        archive.extract("a.txt")
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        # ruleid: meho-archive-read-unbounded
        zf.read("a.txt")
        # ruleid: meho-archive-read-unbounded
        zf.extractall("/tmp/out")
        # ruleid: meho-archive-read-unbounded
        zf.open("a.txt").read()
        # ruleid: meho-archive-read-unbounded
        zf.open("a.txt").read(-1)
        with zf.open("a.txt") as member:
            # ruleid: meho-archive-read-unbounded
            member.read()
            # ok: meho-archive-read-unbounded
            member.read(_MAX + 1)
    other = zipfile.ZipFile(path)
    # ruleid: meho-archive-read-unbounded
    other.read("b.txt")
    # ruleid: meho-archive-read-unbounded
    zlib.decompressobj().decompress(data, 0)
    # ruleid: meho-archive-read-unbounded
    inflater.decompress(data, max_length=0)


def archive_bounded(data: bytes, text: str):
    # ok: meho-archive-read-unbounded
    zlib.decompressobj(wbits=31).decompress(data, _MAX)
    inflater = zlib.decompressobj(-zlib.MAX_WBITS)
    # ok: meho-archive-read-unbounded
    inflater.decompress(data, _MAX)
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
        # ok: meho-archive-read-unbounded
        stream.read(_MAX + 1)
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        # ok: meho-archive-read-unbounded
        zf.open("a.txt").read(_MAX + 1)
        # ok: meho-archive-read-unbounded
        zf.namelist()
    # ok: meho-archive-read-unbounded
    gzip.compress(data)
    # ok: meho-archive-read-unbounded
    zlib.compress(b"")
    # Plain bytes in memory are not compressed.
    # ok: meho-archive-read-unbounded
    io.BytesIO(data).read()
    # ok: meho-archive-read-unbounded
    text.strip()
