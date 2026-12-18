# Fixtures for meho-unsafe-parse.yaml. "ruleid" lines must be reported,
# "ok" lines must not.
import xml.dom.minidom
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

import yaml
from defusedxml.ElementTree import fromstring as safe_fromstring
from lxml import etree


def yaml_loads(text, kwargs):
    # ruleid: meho-yaml-unsafe-load
    yaml.load(text)
    # ruleid: meho-yaml-unsafe-load
    yaml.load(text, Loader=yaml.Loader)
    # ruleid: meho-yaml-unsafe-load
    yaml.unsafe_load(text)
    # ruleid: meho-yaml-unsafe-load
    yaml.full_load(text)
    # ruleid: meho-yaml-unsafe-load
    list(yaml.load_all(text, Loader=yaml.UnsafeLoader))
    # ok: meho-yaml-unsafe-load
    yaml.safe_load(text)
    # ok: meho-yaml-unsafe-load
    yaml.load(text, Loader=yaml.SafeLoader)
    # ok: meho-yaml-unsafe-load
    yaml.safe_load("")


def yaml_load_with_unsafe_default(text, **kwargs):
    # ruleid: meho-yaml-unsafe-load
    kwargs.setdefault("Loader", yaml.UnsafeLoader)
    # ruleid: meho-yaml-unsafe-load
    return yaml.load(text, **kwargs)


def yaml_load_with_safe_default(text, **kwargs):
    # A loader set with setdefault is not checked, so this is reported too.
    # The one reviewed handler that does this is excluded by path.
    kwargs.setdefault("Loader", yaml.SafeLoader)
    # ruleid: meho-yaml-unsafe-load
    return yaml.load(text, **kwargs)


def xml_parses(body, path):
    # ruleid: meho-xml-stdlib-parse
    ET.fromstring(body)
    # ruleid: meho-xml-stdlib-parse
    xml.dom.minidom.parseString(body)
    # ruleid: meho-xml-stdlib-parse
    etree.fromstring(body)
    # ruleid: meho-xml-stdlib-parse
    ET.parse(path)
    # ok: meho-xml-stdlib-parse
    safe_fromstring(body)
    # ok: meho-xml-stdlib-parse
    ET.tostring(safe_fromstring(body))
    # ok: meho-xml-stdlib-parse
    escape(body)
