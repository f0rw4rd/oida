#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MQTT NXC-style callable class."""

from typing import Any, Optional

from oida.connection import NetworkConnection
from oida.protocols.mqtt.scanner import MQTTScanner, dependencies_missing


class mqtt(NetworkConnection):
    """
    MQTT Scanner - NXC-style callable class

    Automatically executes scanning workflow on instantiation.

    Usage:
        result = mqtt(args, db, "192.168.1.100")
    """

    def __init__(self, args: Any, db: Optional[Any], host: str):
        self.protocol_name = "MQTT"
        self.default_port = 1883
        self.conn = None
        self.scanner = None
        self._connection_error = False  # True if connection failed (not auth)
        # Capture the user-supplied port (None when -p is omitted) BEFORE
        # super().__init__() - NetworkConnection.__init__ stamps args.port
        # with default_port whenever it is falsy, which would erase the
        # "unset" sentinel the TLS default below branches on.
        self._user_port = getattr(args, "port", None)
        # Auto-upgrade to MQTT 5.0 if properties are used
        self._auto_upgrade_mqtt_version(args)
        super().__init__(args, db, host)
        self._resolve_default_port()

    def _has_v5_properties(self, args: Any) -> bool:
        """Check if any MQTT 5.0 properties are specified."""
        return any(
            [
                getattr(args, "response_topic", None),
                getattr(args, "correlation_id", None),
                getattr(args, "content_type", None),
                getattr(args, "message_expiry", None),
                getattr(args, "user_prop", None),
            ]
        )

    def _auto_upgrade_mqtt_version(self, args: Any):
        """Auto-upgrade to MQTT 5.0 if properties are used."""
        if self._has_v5_properties(args):
            current_version = getattr(args, "protocol_version", 4)
            if current_version < 5:
                args.protocol_version = 5

    def _build_publish_properties(self) -> Any:
        """Build MQTT 5.0 properties from args.

        Returns:
            Properties object if MQTT 5.0 properties are specified, None otherwise.
        """
        if not self._has_v5_properties(self.args):
            return None

        # Convert args namespace to dict for scanner helper
        args_dict = {
            "response_topic": getattr(self.args, "response_topic", None),
            "correlation_id": getattr(self.args, "correlation_id", None),
            "content_type": getattr(self.args, "content_type", None),
            "message_expiry": getattr(self.args, "message_expiry", None),
            "user_prop": getattr(self.args, "user_prop", None),
        }

        return self.scanner._build_publish_properties(args_dict)

    def _resolve_default_port(self) -> None:
        """Fill in the port the operator did NOT set.

        --port defaults to None so an explicit `-p` (even `-p 1883` with --tls,
        or `-p 8883` without) is always honored. When unset: TLS -> 8883,
        plaintext -> 1883. Previously the default was 1883, so an explicit
        `-p 1883 --tls` was indistinguishable from the default and got silently
        forced to 8883.

        Runs AFTER super().__init__ (from __init__): base stamping has already
        replaced the None sentinel with 1883, so the "unset" check branches on
        _user_port - the pre-super capture - not args.port. proto_flow also
        re-runs this (idempotent) for instances built without __init__ in tests.
        """
        if getattr(self, "_user_port", None) is not None:
            self.args.port = self._user_port
        else:
            tls = getattr(self.args, "tls", False)
            self.args.port = 8883 if tls else self.default_port
            self.logger.debug(
                "--port unset: defaulting to %d (%s)",
                self.args.port,
                "MQTT TLS" if tls else "MQTT plaintext",
            )
        # Keep results["port"] and the logger prefix in sync with the
        # resolved port: record_connect_failure() targets results["port"],
        # and the per-line prefix reads the logger extra. Both still showed
        # 1883 while a TLS scan ran on 8883.
        if hasattr(self, "results") and self.results.get("port") != self.args.port:
            self.results["port"] = self.args.port
            extra = getattr(getattr(self, "logger", None), "extra", None)
            if isinstance(extra, dict):
                extra["port"] = self.args.port

    def proto_flow(self):
        """Execute MQTT scanning workflow"""
        self._resolve_default_port()

        args_dict = self._convert_args_to_dict()
        self.scanner = MQTTScanner(args_dict)

        # Version enumeration (pre-auth, runs before connection)
        if getattr(self.args, "enum_versions", False):
            version_results = self.scanner.enumerate_mqtt_versions()
            self.results["data"]["protocol_versions"] = version_results
            # If only doing version enum, we're done
            if not self._should_continue_after_version_enum():
                # P1 false-positive guard: no version returned a CONNACK means
                # nothing on the port speaks MQTT - do not report success.
                if not version_results.get("versions_supported"):
                    self.results["success"] = False
                    self.results.setdefault(
                        "error",
                        "No MQTT response (no protocol version answered / not an MQTT broker)",
                    )
                return

        # Create connection
        self.create_conn_obj()

        # Show connection status and warnings FIRST
        if self.conn:
            self.enum_host_info()
            self.print_host_info()

        # Stop here if connection failed (no service detected).
        # P1 false-positive guard: a bare TCP connect to a silent or non-MQTT
        # port succeeds, but no CONNACK is ever received, so run() must not
        # default success=True. _connection_error is set precisely when there
        # was a network error or no MQTT-layer response (as opposed to a broker
        # that answered with a CONNACK, even an auth-refused one).
        if self._connection_error:
            # create_conn_obj() already recorded the canonical failure via
            # record_connect_failure() (error string + success=False).
            self.results["success"] = False
            return

        # Check if both publish and listen are requested
        publish_requested = self._has_publish_request()
        listen_requested = getattr(self.args, "listen", False)

        if publish_requested and listen_requested:
            # Combined: subscribe first, then publish, then listen
            self._handle_publish_and_listen()
        else:
            # Handle publish if -m/-f/-n provided (mosquitto_pub style)
            publish_handled = self._handle_publish()

            # Run scan (handles both connected and disconnected cases)
            # Skip enumeration if only publishing (no -e, -D, etc.)
            if not publish_handled or self._should_run_scan():
                self._execute_scan()

        # Fuzzing (if connected)
        if self.conn and getattr(self.args, "fuzz", False):
            self._handle_fuzz()

    def create_conn_obj(self):
        """Create MQTT connection"""
        self.logger.info(f"Connecting to {self.ip}:{self.args.port}")
        self.conn = self.scanner.connect()
        if self.conn:
            self.logger.success(f"Connected to MQTT broker at {self.ip}:{self.args.port}")
            return

        username = getattr(self.args, "username", "")
        auth_result = self.scanner.auth_result

        if auth_result:
            if auth_result.startswith("error:"):
                # Connection error (SSL, network, etc.)
                error_msg = auth_result[7:]  # Remove "error: " prefix
                # Report through the shared vocabulary (GH issue #59); the
                # paho error string classifies into refused/timeout/tls/...
                self._connection_error = True
                from oida.utils.protocol_helpers import classify_connection_failure

                self.record_connect_failure(
                    classify_connection_failure(None, message=error_msg),
                    detail=error_msg[:80],
                )
            else:
                # Server responded but rejected auth - surface as info so the
                # auth result still shows, but don't emit a green success
                # banner for a session we never actually opened. No CONNACK
                # accept means no scan result: without this stamp run()'s
                # None->True default reported auth-refused brokers as
                # successful scans (GH issue #59 review).
                self.logger.info(f"MQTT broker responded at {self.ip}:{self.args.port}")
                if username:
                    self.logger.fail(f"Authentication failed ({username}:***)")
                else:
                    self.logger.fail(f"Auth required ({auth_result})")
                self.results["success"] = False
                self.results.setdefault("error", f"connect auth ({auth_result})")
        else:
            # No CONNACK at all: the transport may be fine (bare TCP connect
            # succeeds to a silent port) but nothing speaks MQTT. Probe to
            # distinguish a transport-level cause from a plain non-MQTT port.
            self._connection_error = True
            from oida.utils.protocol_helpers import probe_connect_failure_cause

            cause = (
                probe_connect_failure_cause(
                    self.ip,
                    int(getattr(self.args, "port", 1883) or 1883),
                    timeout=float(getattr(self.args, "timeout", 2) or 2),
                )
                or "unknown"
            )
            self.record_connect_failure(cause, detail="no MQTT CONNACK", probed=True)

    def enum_host_info(self):
        """Enumerate MQTT broker information"""
        broker_info = {
            "broker_url": f"mqtt{'s' if getattr(self.args, 'tls', False) else ''}://{self.host}:{self.results.get('port', self.default_port)}",
        }
        self.results["data"]["broker_info"] = broker_info

    def print_host_info(self):
        """Display MQTT broker information.

        ``create_conn_obj`` already emitted the connection-success banner;
        skip a redundant ``success()`` here.
        """

        # The "No encryption" and anonymous-access findings are each reported
        # once, from the scanner's _analyze_security(), to avoid duplicate
        # findings for the same broker.

    def _execute_scan(self):
        """Execute MQTT scanning"""
        scan_results = self.scanner.discover(self.conn)
        self.results["data"]["scan_results"] = scan_results
        # All logging is now handled by the scanner during enumeration

    def _has_publish_request(self) -> bool:
        """Check if publish was requested via -m, -f, or -n."""
        message = getattr(self.args, "message", None)
        payload_file = getattr(self.args, "payload_file", None)
        null_msg = getattr(self.args, "null", False)
        return bool(message or payload_file or null_msg)

    def _build_payload(self):
        """Build payload from args. Returns (payload, error_msg) tuple."""
        message = getattr(self.args, "message", None)
        payload_file = getattr(self.args, "payload_file", None)
        null_msg = getattr(self.args, "null", False)

        try:
            if null_msg:
                return b"", None
            elif payload_file:
                with open(payload_file, "rb") as f:
                    return f.read(), None
            else:
                if message is None:
                    return None, "No message, payload file, or null flag provided"
                if getattr(self.args, "hex", False):
                    clean = message.replace(":", "").replace(" ", "").replace("0x", "")
                    return bytes.fromhex(clean), None
                else:
                    return message.encode("utf-8"), None
        except FileNotFoundError as e:
            self.logger.debug(f"Payload file read failed: {e}")
            return None, f"Payload file not found: {payload_file}"
        except ValueError as e:
            self.logger.debug(f"Hex payload decode failed: {e}")
            return None, f"Invalid hex payload: {e}"

    def _handle_publish_and_listen(self):
        """Handle combined publish + listen (subscribe first, then publish).

        Supports comma-separated topics: -t "pub_topic,sub_topic1,sub_topic2"
        - First topic is used for publishing
        - All topics are subscribed to
        - Response topic is auto-subscribed if specified
        """
        # Safety check
        if not self.require_confirm("--confirm", detail="Publish requires --confirm flag"):
            return
        # Get and parse topics (comma-separated)
        topics_arg = getattr(self.args, "topics", None)
        if not topics_arg or topics_arg == "#":
            # Refused publish must fail the run (success=None -> false positive).
            msg = "Publish requires -t TOPIC (not wildcard only)"
            self.logger.fail(msg)
            self._stamp_refusal(msg)
            return

        # Parse comma-separated topics
        topics = [t.strip() for t in topics_arg.split(",") if t.strip()]
        if not topics:
            msg = "No valid topics specified"
            self.logger.fail(msg)
            self._stamp_refusal(msg)
            return

        # First topic is for publishing, all topics for subscribing
        publish_topic = topics[0]
        subscribe_topics = list(topics)  # Copy to avoid modifying original

        # Auto-subscribe to response topic if specified
        response_topic = getattr(self.args, "response_topic", None)
        if response_topic and response_topic not in subscribe_topics:
            subscribe_topics.append(response_topic)
            self.logger.debug(f"Auto-subscribed to response topic: {response_topic}")

        if publish_topic == "#":
            msg = "Cannot publish to wildcard (#)"
            self.logger.fail(msg)
            self._stamp_refusal(msg)
            return

        if not self.conn:
            msg = "Cannot publish without connection"
            self.logger.fail(msg)
            self._stamp_refusal(msg)
            return

        # Build payload
        payload, error = self._build_payload()
        if error:
            self.logger.fail(error)
            self._stamp_refusal(error)
            return

        # Build MQTT 5.0 properties if specified
        properties = self._build_publish_properties()

        # Log if auto-upgraded to MQTT 5.0
        if properties:
            self.logger.debug("Auto-upgraded to MQTT 5.0 (properties specified)")

        # Call combined subscribe-publish-listen
        qos = getattr(self.args, "qos", 0)
        retain = getattr(self.args, "retain", False)
        result = self.scanner.publish_and_listen(
            self.conn,
            publish_topic,
            payload,
            qos,
            retain,
            subscribe_topics=subscribe_topics,
            properties=properties,
        )
        self.results["data"]["publish_and_listen"] = result

    def _handle_publish(self) -> bool:
        """Handle MQTT publish only (no listen).

        Returns:
            True if publish was requested (handled), False otherwise.
        """
        if not self._has_publish_request():
            return False

        # Safety check
        if not self.require_confirm("--confirm", detail="Publish requires --confirm flag"):
            return True
        # Get topic
        topic = getattr(self.args, "topics", None)
        if not topic or topic == "#":
            # Refused publish must fail the run: logger.fail alone left
            # success=None -> run() reported the refused publish as success (exit 0).
            msg = "Publish requires -t TOPIC (not wildcard)"
            self.logger.fail(msg)
            self._stamp_refusal(msg)
            return True

        if not self.conn:
            msg = "Cannot publish without connection"
            self.logger.fail(msg)
            self._stamp_refusal(msg)
            return True

        # Build payload
        payload, error = self._build_payload()
        if error:
            self.logger.fail(error)
            self._stamp_refusal(error)
            return True

        # Build MQTT 5.0 properties if specified
        properties = self._build_publish_properties()

        # Log if auto-upgraded to MQTT 5.0
        if properties:
            self.logger.debug("Auto-upgraded to MQTT 5.0 (properties specified)")

        # Publish
        qos = getattr(self.args, "qos", 0)
        retain = getattr(self.args, "retain", False)
        result = self.scanner.publish_message(
            self.conn, topic, payload, qos, retain, properties=properties
        )
        self.results["data"]["publish"] = result

        return True

    def _should_run_scan(self) -> bool:
        """Check if enumeration/scan should run (for publish+scan combo)."""
        # Run scan if any enumeration flags are set
        return (
            getattr(self.args, "enumerate", False)
            or getattr(self.args, "enumerate_common", False)
            or getattr(self.args, "default_creds", False)
            or getattr(self.args, "listen", False)
            or getattr(self.args, "fuzz", False)
        )

    def _should_continue_after_version_enum(self) -> bool:
        """Check if we should continue after version enumeration.

        Returns False if -P was the only action requested.
        """
        return (
            getattr(self.args, "enumerate", False)
            or getattr(self.args, "enumerate_common", False)
            or getattr(self.args, "default_creds", False)
            or getattr(self.args, "listen", False)
            or getattr(self.args, "fuzz", False)
            or self._has_publish_request()
        )

    def _handle_fuzz(self):
        """Handle MQTT publish fuzzing"""
        if not self.require_confirm(
            "--fuzz", detail="--fuzz requires --confirm flag (publishes to topics)"
        ):
            return
        if not self.conn:
            self.logger.fail("Cannot fuzz without connection")
            return

        iterations = getattr(self.args, "fuzz_iterations", 20)

        # Determine topics to fuzz
        fuzz_topics_str = getattr(self.args, "fuzz_topics", "")
        if fuzz_topics_str:
            topics = [t.strip() for t in fuzz_topics_str.split(",") if t.strip()]
        else:
            # Use discovered topics from scan
            topics = list(self.scanner.topics_discovered)

        if not topics:
            self.logger.warning("No topics available for fuzzing")
            self.results["success"] = False
            self.results["error"] = "No topics available for fuzzing"
            return

        # fuzz_publish_payloads() caps at MAX_FUZZ_TOPICS topics; log the
        # effective count so it matches what actually gets fuzzed.
        from oida.protocols.mqtt.mixins.messaging import MAX_FUZZ_TOPICS

        effective_topics = min(len(topics), MAX_FUZZ_TOPICS)
        self.logger.display(
            f"Starting publish fuzzing on {effective_topics} topic(s) "
            f"(of {len(topics)} discovered) with {iterations} payloads each..."
        )

        # Call scanner's fuzz method
        fuzz_results = self.scanner.fuzz_publish_payloads(self.conn, topics, iterations)

        # Report results
        self.logger.display("\nFuzzing complete:")
        self.logger.display(f"  Payloads tested: {fuzz_results['tested']}")
        self.logger.display(f"  Successfully published: {fuzz_results['published']}")
        if fuzz_results["errors"]:
            self.logger.warning(f"  Errors: {len(fuzz_results['errors'])}")

        self.results["data"]["fuzz_results"] = fuzz_results

    def cleanup(self):
        """Cleanup MQTT connection"""
        if self.conn:
            try:
                self.scanner.disconnect(self.conn)
                self.logger.debug("MQTT connection closed")
            except Exception as e:
                self.logger.debug(f"Error closing connection: {e}")
            finally:
                self.conn = None  # Prevent duplicate cleanup

    @staticmethod
    def check_dependencies() -> bool:
        return not dependencies_missing
