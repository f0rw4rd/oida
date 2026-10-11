#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit tests for the S7PlusScanner wrapper surface (areas, tags, blocks,
alarms, subscriptions, session state). The s7commplus client is faked; no
network and no s7commplus import."""

from unittest.mock import MagicMock, patch

from oida.protocols.snap7.s7plus_scanner import S7PlusScanner


def _scanner(client=None):
    scanner = S7PlusScanner({"rhost": "10.0.0.1", "rport": 102})
    scanner.client = client
    return scanner


class TestAreaWrappers:
    def test_none_client_guards(self):
        scanner = _scanner(None)
        assert scanner.read_area("M", 0, 4) == b""
        scanner.write_area("M", 0, b"\x00")  # no raise

    def test_read_area_maps_letters_to_rids(self):
        client = MagicMock()
        client.read_area.return_value = b"\x01\x02"
        scanner = _scanner(client)
        assert scanner.read_area("I", 0, 2) == b"\x01\x02"
        assert client.read_area.call_args[0] == (80, 0, 2)
        # lowercase accepted
        scanner.read_area("q", 4, 1)
        assert client.read_area.call_args[0] == (81, 4, 1)

    def test_write_area_maps_letters_to_rids(self):
        client = MagicMock()
        scanner = _scanner(client)
        scanner.write_area("M", 8, b"\xff")
        assert client.write_area.call_args[0] == (82, 8, b"\xff")

    def test_unknown_area_letter_raises(self):
        scanner = _scanner(MagicMock())
        try:
            scanner.read_area("X", 0, 1)
        except KeyError:
            pass
        else:
            raise AssertionError("unknown area letter must raise KeyError")

    def test_area_rid_table(self):
        assert S7PlusScanner.AREA_RIDS == {"I": 80, "Q": 81, "M": 82, "C": 83, "T": 84}


class TestTagWrappers:
    def test_none_client_guards(self):
        scanner = _scanner(None)
        assert scanner.browse() == []
        assert scanner.read_tags(["DB1.a"]) == []
        scanner.write_tag("DB1.a", b"\x00")  # no raise

    def test_browse_pass_through(self):
        client = MagicMock()
        client.browse.return_value = [{"name": "DB1.val"}]
        assert _scanner(client).browse() == [{"name": "DB1.val"}]

    def test_read_tags_pass_through(self):
        client = MagicMock()
        client.read_tags.return_value = ["r1"]
        scanner = _scanner(client)
        assert scanner.read_tags(["DB1.val"]) == ["r1"]
        assert client.read_tags.call_args[0] == (["DB1.val"],)

    def test_write_tag_pass_through(self):
        client = MagicMock()
        scanner = _scanner(client)
        scanner.write_tag("DB1.val", b"\x01")
        assert client.write_tag.call_args[0] == ("DB1.val", b"\x01")


class TestExploreWrapper:
    def test_none_client_guard(self):
        assert _scanner(None).explore_xml() is None

    def test_explore_xml_pass_through(self):
        client = MagicMock()
        client.explore_xml.return_value = "<xml/>"
        scanner = _scanner(client)
        assert scanner.explore_xml(42) == "<xml/>"
        assert client.explore_xml.call_args[0] == (42,)


class TestBlockWrappers:
    def test_none_client_guards(self):
        scanner = _scanner(None)
        assert scanner.upload_block("DB", 1) == b""
        scanner.download_block("DB", 1, b"\x00")  # no raise

    def test_upload_block_maps_type_letters(self):
        client = MagicMock()
        client.upload_block.return_value = b"blk"
        scanner = _scanner(client)
        assert scanner.upload_block("FB", 10) == b"blk"
        assert client.upload_block.call_args[0] == (23, 10)
        scanner.upload_block("fc", 3)
        assert client.upload_block.call_args[0] == (24, 3)

    def test_download_block_maps_type_letters(self):
        client = MagicMock()
        scanner = _scanner(client)
        scanner.download_block("DB", 5, b"\x00\x01")
        assert client.download_block.call_args[0] == (25, 5, b"\x00\x01")

    def test_unknown_block_type_raises(self):
        scanner = _scanner(MagicMock())
        try:
            scanner.upload_block("XX", 1)
        except KeyError:
            pass
        else:
            raise AssertionError("unknown block type must raise KeyError")

    def test_block_type_rid_table(self):
        assert S7PlusScanner.BLOCK_TYPE_RIDS == {
            "DB": 25,
            "FB": 23,
            "FC": 24,
            "SDB": 26,
            "SFB": 32,
            "SFC": 33,
        }


class TestAlarmSubscriptionWrappers:
    def test_none_client_guards(self):
        scanner = _scanner(None)
        assert scanner.read_alarms() == []
        assert scanner.create_subscription([]) == 0
        assert scanner.receive_subscription_notification() is None
        scanner.delete_subscription(1)  # no raise

    def test_read_alarms_pass_through(self):
        client = MagicMock()
        client.read_alarms.return_value = ["alarm"]
        assert _scanner(client).read_alarms() == ["alarm"]

    def test_create_subscription_pass_through(self):
        client = MagicMock()
        client.create_subscription.return_value = 7
        scanner = _scanner(client)
        assert scanner.create_subscription(["i1"], cycle_ms=250) == 7
        assert client.create_subscription.call_args == (
            (["i1"],),
            {"cycle_ms": 250},
        )

    def test_receive_and_delete_pass_through(self):
        client = MagicMock()
        client.receive_subscription_notification.return_value = "notif"
        scanner = _scanner(client)
        assert scanner.receive_subscription_notification() == "notif"
        scanner.delete_subscription(9)
        assert client.delete_subscription.call_args[0] == (9,)


class TestBatchedDbIo:
    def test_none_client_guards(self):
        scanner = _scanner(None)
        assert scanner.db_read_multi([(1, 0, 10)]) == []
        scanner.db_write_multi([(1, 0, b"\x00", None)])  # no raise

    def test_db_read_multi_pass_through(self):
        client = MagicMock()
        client.db_read_multi.return_value = [b"\x01\x02"]
        scanner = _scanner(client)
        assert scanner.db_read_multi([(1, 0, 2)]) == [b"\x01\x02"]
        assert client.db_read_multi.call_args[0] == ([(1, 0, 2)],)

    def test_db_write_multi_pass_through(self):
        client = MagicMock()
        scanner = _scanner(client)
        items = [(1, 0, b"\x01", "BLOB")]
        scanner.db_write_multi(items)
        assert client.db_write_multi.call_args[0] == (items,)


class TestSymbolicTagWrappers:
    def test_none_client_guards(self):
        scanner = _scanner(None)
        assert scanner.read_tag("x") == b""
        assert scanner.write_tags({"x": b"\x00"}) == []
        assert scanner.resolve_tag("x") is None
        assert scanner.refresh_tag_catalog() is None
        scanner.invalidate_tag_catalog()  # no raise

    def test_read_tag_pass_through(self):
        client = MagicMock()
        client.read_tag.return_value = b"\x01\x02"
        scanner = _scanner(client)
        assert scanner.read_tag("DB1.a") == b"\x01\x02"
        assert client.read_tag.call_args[0] == ("DB1.a",)

    def test_write_tags_pass_through(self):
        client = MagicMock()
        client.write_tags.return_value = ["r"]
        scanner = _scanner(client)
        assert scanner.write_tags({"DB1.a": b"\xff"}) == ["r"]
        assert client.write_tags.call_args[0] == ({"DB1.a": b"\xff"},)

    def test_resolve_tag_pass_through(self):
        client = MagicMock()
        client.resolve_tag.return_value = "tag"
        scanner = _scanner(client)
        assert scanner.resolve_tag("DB1.a") == "tag"
        assert client.resolve_tag.call_args[0] == ("DB1.a",)

    def test_catalog_pass_through(self):
        client = MagicMock()
        client.refresh_tag_catalog.return_value = "catalog"
        scanner = _scanner(client)
        assert scanner.refresh_tag_catalog() == "catalog"
        scanner.invalidate_tag_catalog()
        client.invalidate_tag_catalog.assert_called_once()


class TestExploreTreeWrapper:
    def test_none_client_guard(self):
        assert _scanner(None).explore_tree() == b""

    def test_explore_tree_pass_through(self):
        client = MagicMock()
        client.explore.return_value = b"\x01\x02"
        scanner = _scanner(client)
        assert scanner.explore_tree(5, [1, 2]) == b"\x01\x02"
        assert client.explore.call_args[0] == (5, [1, 2])


class TestSubscriptionLifecycleWrappers:
    def test_none_client_guards(self):
        scanner = _scanner(None)
        assert list(scanner.iter_subscription_notifications(1)) == []
        assert scanner.subscription_diagnostics(1) is None
        assert scanner.resubscribe() is None
        scanner.forget_lost_subscriptions()  # no raise
        scanner.add_subscription_callback(1, lambda n: None)  # no raise
        scanner.remove_subscription_callback(1, lambda n: None)  # no raise

    def test_iter_subscription_notifications_pass_through(self):
        client = MagicMock()
        client.iter_subscription_notifications.return_value = iter(["n1", "n2"])
        scanner = _scanner(client)
        assert list(scanner.iter_subscription_notifications(3, limit=2)) == ["n1", "n2"]
        assert client.iter_subscription_notifications.call_args[0] == (3, 2)

    def test_subscription_diagnostics_pass_through(self):
        client = MagicMock()
        client.subscription_diagnostics.return_value = "diag"
        scanner = _scanner(client)
        assert scanner.subscription_diagnostics(3) == "diag"
        assert client.subscription_diagnostics.call_args[0] == (3,)

    def test_resubscribe_and_forget_pass_through(self):
        client = MagicMock()
        client.resubscribe.return_value = "restore"
        scanner = _scanner(client)
        assert scanner.resubscribe() == "restore"
        scanner.forget_lost_subscriptions()
        client.forget_lost_subscriptions.assert_called_once()

    def test_add_remove_callback_pass_through(self):
        client = MagicMock()
        scanner = _scanner(client)
        cb = lambda n: None  # noqa: E731
        scanner.add_subscription_callback(3, cb)
        assert client.add_subscription_callback.call_args[0] == (3, cb)
        scanner.remove_subscription_callback(3, cb)
        assert client.remove_subscription_callback.call_args[0] == (3, cb)


class TestAlarmSubscriptionLifecycle:
    def test_none_client_guards(self):
        scanner = _scanner(None)
        assert scanner.create_alarm_subscription() == 0
        assert scanner.receive_alarm_notification() is None
        scanner.delete_alarm_subscription(1)  # no raise

    def test_create_alarm_subscription_pass_through(self):
        client = MagicMock()
        client.create_alarm_subscription.return_value = 5
        scanner = _scanner(client)
        assert scanner.create_alarm_subscription(language_ids=[1033], credit_limit=20) == 5
        assert client.create_alarm_subscription.call_args == (
            (),
            {"language_ids": [1033], "domains": None, "credit_limit": 20},
        )

    def test_receive_and_delete_alarm_pass_through(self):
        client = MagicMock()
        client.receive_alarm_notification.return_value = "alarm-notif"
        scanner = _scanner(client)
        assert scanner.receive_alarm_notification() == "alarm-notif"
        scanner.delete_alarm_subscription(5)
        assert client.delete_alarm_subscription.call_args[0] == (5,)


class TestSessionState:
    def test_none_client_guard(self):
        assert _scanner(None).session_state() == {}

    def test_session_state_collects_properties(self):
        client = MagicMock()
        client.connected = True
        client.protocol_version = 2
        client.session_setup_ok = True
        client.tls_active = False
        assert _scanner(client).session_state() == {
            "connected": True,
            "protocol_version": 2,
            "session_setup_ok": True,
            "tls_active": False,
        }


class TestConnectWiring:
    def test_connect_passes_rack_slot_password(self):
        client = MagicMock()
        with patch("oida.protocols.snap7.s7plus_scanner._s7commplus") as mod:
            mod.Client.return_value = client
            scanner = S7PlusScanner(
                {"rhost": "10.0.0.1", "rport": 102, "rack": 1, "slot": 2, "password": "pw"}
            )
            assert scanner.connect("10.0.0.1", 102) is client
        assert client.connect.call_args == (
            (),
            {"host": "10.0.0.1", "port": 102, "rack": 1, "slot": 2, "password": "pw"},
        )

    def test_connect_empty_password_becomes_none(self):
        client = MagicMock()
        with patch("oida.protocols.snap7.s7plus_scanner._s7commplus") as mod:
            mod.Client.return_value = client
            scanner = S7PlusScanner({"rhost": "10.0.0.1", "rport": 102})
            scanner.connect("10.0.0.1", 102)
        assert client.connect.call_args[1]["password"] is None
