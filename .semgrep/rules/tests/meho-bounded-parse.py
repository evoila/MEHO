# Fixtures for meho-bounded-parse.yaml. "ruleid" lines must be reported,
# "ok" lines must not.
import io
import shutil
import zipfile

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
    yaml.full_load(text)
    # ruleid: meho-connector-unbounded-parse
    list(yaml.unsafe_load_all(text))
    # ruleid: meho-connector-unbounded-parse
    yaml.compose(text)
    # ruleid: meho-connector-unbounded-parse
    loader = yaml.SafeLoader(text)
    # ruleid: meho-connector-unbounded-parse
    yaml.CSafeLoader(text).get_single_data()
    # ok: meho-connector-unbounded-parse
    yaml.SafeLoader.add_constructor("!x", None)
    # ok: meho-connector-unbounded-parse
    safe_yaml_load(text)
    # ok: meho-connector-unbounded-parse
    yaml.safe_dump({"a": 1})


def zip_reads(data, path):
    # ruleid: meho-connector-unbounded-parse
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        zf.read("a")
    # ruleid: meho-connector-unbounded-parse
    zipfile.ZipFile(path).read("a")
    # ruleid: meho-connector-unbounded-parse
    zipfile.Path(path)
    # ruleid: meho-connector-unbounded-parse
    shutil.unpack_archive(path, "/tmp/out")
    # ok: meho-connector-unbounded-parse
    read_zip_member_bounded(data, "a")
    # ok: meho-connector-unbounded-parse
    zipfile.is_zipfile(path)
