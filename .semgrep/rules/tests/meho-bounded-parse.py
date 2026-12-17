# Fixtures for meho-bounded-parse.yaml. "ruleid" lines must be reported,
# "ok" lines must not.
import io
import shutil
import zipfile
from zipfile import ZipFile

import yaml
from meho_connector_kit import read_zip_member_bounded, safe_yaml_load
from yaml import safe_load


def yaml_reads(text):
    # ruleid: meho-connector-unbounded-parse
    yaml.safe_load(text)
    # ruleid: meho-connector-unbounded-parse
    safe_load(text)
    # ruleid: meho-connector-unbounded-parse
    list(yaml.safe_load_all(text))
    # ruleid: meho-connector-unbounded-parse
    yaml.load(text, Loader=yaml.SafeLoader)
    # ruleid: meho-connector-unbounded-parse
    yaml.compose(text)
    # ok: meho-connector-unbounded-parse
    safe_yaml_load(text)
    # ok: meho-connector-unbounded-parse
    yaml.safe_dump({"a": 1})


def zip_reads(data, path):
    # ruleid: meho-connector-unbounded-parse
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        zf.read("a")
    # ruleid: meho-connector-unbounded-parse
    ZipFile(path).read("a")
    # ruleid: meho-connector-unbounded-parse
    zipfile.Path(path)
    # ruleid: meho-connector-unbounded-parse
    shutil.unpack_archive(path, "/tmp/out")
    # ok: meho-connector-unbounded-parse
    read_zip_member_bounded(data, "a")
    # ok: meho-connector-unbounded-parse
    zipfile.is_zipfile(path)
