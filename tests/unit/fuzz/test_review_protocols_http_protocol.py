"""Regression tests for review findings in fuzz/protocols/http_protocol.py."""

import pytest

from oida.fuzz.core.config import FuzzerConfig
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols.http_protocol import HTTPFuzzer

pytestmark = pytest.mark.core


def mk(options=None, enumerate=False):
    cfg = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=9999,
        protocol="http",
        log_session=False,
        console_output=False,
        web_interface=False,
        enumerate=enumerate,
        skip_pre_send_checks=True,
        boofuzz_db=False,
        protocol_options=options or {},
    )
    return HTTPFuzzer(cfg, MockConnectionFactory())


def node_names(fz):
    return {n.name for n in fz.session.nodes.values()}


def test_basic_auth_request_has_authorization_header_name():
    fz = mk()
    node = next(n for n in fz.session.nodes.values() if n.name == "BasicAuth_Transformer")
    assert b"\r\nAuthorization: Basic " in node.render()


def test_only_webdav_methods_does_not_crash():
    names = node_names(mk({"methods": "PROPFIND"}))
    assert "HTTP_Unified_Standard" not in names
    assert "WebDAV_Methods" in names


def test_only_special_methods_does_not_crash():
    names = node_names(mk({"methods": "TRACE,CONNECT"}))
    assert "HTTP_Special_Methods" in names


def test_webdav_forced_on_survives_failed_detection():
    fz = mk({"webdav": True}, enumerate=True)
    fz.capabilities = {"methods": set(), "webdav": False}
    assert fz._supports_webdav() is True


def test_user_webdav_methods_survive_failed_detection():
    fz = mk({"methods": "PROPFIND,MKCOL"}, enumerate=True)
    fz.capabilities = {"methods": set(), "webdav": False}
    assert fz._supports_webdav() is True


def test_probe_failure_does_not_disable_webdav():
    fz = mk(enumerate=True)
    fz.capabilities = {"methods": set(), "webdav": False, "probe_failed": True}
    assert fz._supports_webdav() is True


def test_probe_connection_refused_marks_probe_failed():
    fz = mk(enumerate=True)
    caps = fz._probe_server_capabilities(fz.config)  # nothing listens on 9999
    assert caps.get("probe_failed") is True


def test_header_option_keeps_commas_in_value():
    fz = mk({"header": "Accept:text/html,application/json"})
    assert fz.custom_headers == [("Accept", "text/html,application/json")]


def test_header_option_comma_separated_headers_still_split():
    fz = mk({"header": "X-A:1,X-B:2"})
    assert fz.custom_headers == [("X-A", "1"), ("X-B", "2")]


def test_header_option_xff_list():
    fz = mk({"header": "X-Forwarded-For:1.1.1.1, 2.2.2.2"})
    assert fz.custom_headers == [("X-Forwarded-For", "1.1.1.1, 2.2.2.2")]
