"""
OPC UA Writes Mixin

Provides write operations and write access testing functionality.
"""

from oida.protocols.opcua.helpers import ua


class WritesMixin:
    """Mixin providing OPC UA write operations."""

    async def _write_value(self):
        """Write a value to a specific node."""
        node_id = getattr(self.args, "node_id", None)
        value_str = getattr(self.args, "write_value", None)
        confirm = self._confirm_flag()

        if not node_id:
            self.logger.fail("--write-value requires --node-id to specify target node")
            return

        if not confirm:
            self.logger.fail("--write-value requires --confirm (dangerous operation)")
            # A refused write must not ride the connect flow's success=True:
            # mark the run failed and record the refusal (same contract as
            # --call-method in methods.py).
            self.results["success"] = False
            self.results["data"]["refused"] = "--write-value requires --confirm"
            return

        try:
            node = self._client.get_node(node_id)
            name = await node.read_browse_name()

            # Read current value and data type
            current_value = await node.read_value()
            data_type = await node.read_data_type()
            dt_node = self._client.get_node(data_type)
            dt_name = await dt_node.read_browse_name()

            self.logger.display(f"Node: {name.Name} ({node_id})")
            self.logger.display(f"  DataType: {dt_name.Name}")
            self.logger.display(f"  Current: {current_value}")

            # Convert value based on data type
            new_value = self._convert_value(value_str, dt_name.Name, current_value)

            if new_value is None:
                self.logger.fail(f"Could not convert '{value_str}' to {dt_name.Name}")
                return

            # Write the value
            await node.write_value(new_value)

            # Verify
            verify_value = await node.read_value()
            self.logger.success(f"  Written: {new_value}")
            self.logger.display(f"  Verified: {verify_value}")

            self.results["data"]["write"] = {
                "node_id": node_id,
                "name": name.Name,
                "old_value": str(current_value),
                "new_value": str(new_value),
                "verified": str(verify_value),
            }

        except Exception as e:
            self.logger.debug("write value failed: %s", e)
            self.logger.fail(f"Write failed: {e}")

    def _convert_value(self, value_str: str, data_type: str, current_value):
        """Convert string value to appropriate OPC UA type."""
        try:
            dt_lower = data_type.lower()

            # Boolean. Only accept recognized tokens: anything else (e.g. a
            # typo'd "ture") used to fall through to False and silently write
            # the WRONG value on a --confirm-gated live write.
            if dt_lower == "boolean":
                token = value_str.strip().lower()
                if token in ("true", "1", "yes", "on"):
                    return ua.Variant(True, ua.VariantType.Boolean)
                if token in ("false", "0", "no", "off"):
                    return ua.Variant(False, ua.VariantType.Boolean)
                self.logger.fail(f"Value {value_str!r} is not a valid boolean")
                return None

            # Integer types (range-checked so an out-of-range value fails
            # loudly here instead of wrapping mod 2ⁿ deep in UA encoding on a
            # --confirm-gated live write). Each is wrapped in a ua.Variant with
            # the node's own VariantType: a bare Python int makes asyncua infer
            # Int64, so an Int32/UInt16 node would be written as the wrong type.
            int_ranges = {
                "sbyte": (-(2**7), 2**7 - 1, "SByte"),
                "int16": (-(2**15), 2**15 - 1, "Int16"),
                "int32": (-(2**31), 2**31 - 1, "Int32"),
                "int64": (-(2**63), 2**63 - 1, "Int64"),
                "byte": (0, 2**8 - 1, "Byte"),
                "uint16": (0, 2**16 - 1, "UInt16"),
                "uint32": (0, 2**32 - 1, "UInt32"),
                "uint64": (0, 2**64 - 1, "UInt64"),
            }
            if dt_lower in int_ranges:
                ival = int(value_str)
                lo, hi, vt_name = int_ranges[dt_lower]
                if not (lo <= ival <= hi):
                    self.logger.fail(f"Value {ival} out of range for {data_type} [{lo}, {hi}]")
                    return None
                return ua.Variant(ival, getattr(ua.VariantType, vt_name))

            # Float types - carry the node's own VariantType so a Float node is
            # not promoted to Double by asyncua's default inference.
            if dt_lower in ("float", "double"):
                vt_name = "Float" if dt_lower == "float" else "Double"
                return ua.Variant(float(value_str), getattr(ua.VariantType, vt_name))

            # String
            if dt_lower == "string":
                return value_str

            # DateTime - try ISO format
            if dt_lower in ("datetime", "utctime"):
                from datetime import datetime

                return datetime.fromisoformat(value_str)

            # Fallback: try to match current value type
            if current_value is not None:
                val_type = type(current_value)
                return val_type(value_str)

            # Last resort: return as string
            return value_str

        except Exception as e:
            self.logger.debug("convert value failed: %s", e)
            return None

    async def _test_write_access_scan(self):
        """Scan address space for writable nodes using AccessLevel attribute.

        Uses UserAccessLevel attribute bitmask to detect write permissions
        without performing actual write operations. This is faster and safer.

        AccessLevel bitmask:
          Bit 0 (0x01): CurrentRead
          Bit 1 (0x02): CurrentWrite
          Bit 2 (0x04): HistoryRead
          Bit 3 (0x08): HistoryWrite
        """
        self.logger.display("Scanning for writable nodes (AccessLevel check)...")

        writable_nodes = []
        read_only_nodes = []
        objects = self._client.get_objects_node()

        async def check_node(node, depth=0):
            if depth > 3 or len(writable_nodes) >= 50:
                return

            try:
                children = await node.get_children()
                for child in children:
                    try:
                        node_class = await child.read_node_class()
                        if node_class == ua.NodeClass.Variable:
                            # Check UserAccessLevel attribute (respects current user permissions)
                            try:
                                access = await child.read_attribute(ua.AttributeIds.UserAccessLevel)
                                level = access.Value.Value

                                can_read = (level & 0x01) != 0
                                can_write = (level & 0x02) != 0
                                can_history_read = (level & 0x04) != 0
                                can_history_write = (level & 0x08) != 0

                                name = await child.read_browse_name()
                                node_info = {
                                    "node_id": str(child.nodeid),
                                    "name": name.Name,
                                    "access_level": level,
                                    "can_read": can_read,
                                    "can_write": can_write,
                                    "can_history_read": can_history_read,
                                    "can_history_write": can_history_write,
                                }

                                # Check AccessRestrictions (IP/network/encryption requirements)
                                try:
                                    restrictions = await child.read_attribute(
                                        ua.AttributeIds.AccessRestrictions
                                    )
                                    restriction_val = restrictions.Value.Value
                                    if restriction_val:
                                        restriction_flags = []
                                        if restriction_val & 0x01:
                                            restriction_flags.append("SignReq")
                                        if restriction_val & 0x02:
                                            restriction_flags.append("EncryptReq")
                                        if restriction_val & 0x04:
                                            restriction_flags.append("SessionReq")
                                        node_info["restrictions"] = restriction_val
                                        node_info["restriction_flags"] = restriction_flags
                                except Exception as e:
                                    self.logger.debug("check node failed: %s", e)
                                    pass  # AccessRestrictions not supported by all servers

                                if can_write:
                                    writable_nodes.append(node_info)
                                    flags = []
                                    if can_history_write:
                                        flags.append("HistWrite")
                                    if node_info.get("restriction_flags"):
                                        flags.extend(node_info["restriction_flags"])
                                    flag_str = f" [{','.join(flags)}]" if flags else ""
                                    self.logger.success(
                                        f"[WRITABLE] {name.Name} ({child.nodeid}){flag_str}"
                                    )
                                elif can_read:
                                    read_only_nodes.append(node_info)

                            except Exception as e:
                                self.logger.debug(
                                    f"Could not read AccessLevel for {child.nodeid}: {e}"
                                )

                        await check_node(child, depth + 1)
                    except Exception as e:
                        self.logger.debug("check node failed: %s", e)
                        pass
            except Exception as e:
                self.logger.debug("check node failed: %s", e)
                pass

        await check_node(objects)

        if writable_nodes:
            self.logger.security_finding(
                "Writable access",
                detail=f"Found {len(writable_nodes)} writable nodes",
            )
        else:
            self.logger.display("No writable nodes found")

        self.logger.display(f"Read-only nodes: {len(read_only_nodes)}")

        self.results["data"]["writable_nodes"] = writable_nodes
        self.results["data"]["read_only_nodes"] = len(read_only_nodes)
