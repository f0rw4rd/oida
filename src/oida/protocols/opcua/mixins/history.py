"""
OPC UA History Mixin

Provides historical data reading and historizing node discovery functionality.
"""

from oida.protocols.opcua.helpers import ua


class HistoryMixin:
    """Mixin providing OPC UA historical data operations."""

    async def _read_history(self):
        """Read historical data from a node."""
        from datetime import datetime, timedelta, timezone

        node_id = getattr(self.args, "node_id", None)
        if not node_id:
            self.logger.fail("--history-read requires --node-id")
            # Missing required arg for the requested op: stamp failure (rc 1).
            self.results["success"] = False
            self.results["error"] = "--history-read requires --node-id"
            return

        try:
            node = self._client.get_node(node_id)
            node_name = await node.read_browse_name()

            # Check if node supports historizing
            try:
                historizing = await node.read_attribute(ua.AttributeIds.Historizing)
                if not historizing.Value.Value:
                    self.logger.warning(f"Node {node_id} does not have historizing enabled")
            except Exception as e:
                self.logger.debug("read history failed: %s", e)

            # Parse time range
            end_time = datetime.now(timezone.utc)
            start_time = end_time - timedelta(days=1)  # Default: last 24 hours

            def _as_utc(dt: datetime) -> datetime:
                # fromisoformat yields a naive datetime when no offset is given;
                # assume UTC so it stays comparable with the UTC-aware default
                # and read_raw_history does not raise on naive/aware mixing.
                if dt.tzinfo is None:
                    return dt.replace(tzinfo=timezone.utc)
                return dt.astimezone(timezone.utc)

            if getattr(self.args, "history_start", None):
                try:
                    start_time = _as_utc(datetime.fromisoformat(self.args.history_start))
                except ValueError as e:
                    self.logger.debug("read history failed: %s", e)
                    self.logger.fail(f"Invalid start time format: {self.args.history_start}")
                    # Rejected arg: stamp failure (rc 1), not log-and-exit-0.
                    self.results["success"] = False
                    self.results["error"] = f"Invalid start time format: {self.args.history_start}"
                    return

            if getattr(self.args, "history_end", None):
                try:
                    end_time = _as_utc(datetime.fromisoformat(self.args.history_end))
                except ValueError as e:
                    self.logger.debug("read history failed: %s", e)
                    self.logger.fail(f"Invalid end time format: {self.args.history_end}")
                    # Rejected arg: stamp failure (rc 1), not log-and-exit-0.
                    self.results["success"] = False
                    self.results["error"] = f"Invalid end time format: {self.args.history_end}"
                    return

            max_values = getattr(self.args, "history_max", 100)
            raw_mode = getattr(self.args, "history_raw", False)

            self.logger.display(f"Reading historical data from {node_name.Name} ({node_id})")
            self.logger.display(f"  Time range: {start_time.isoformat()} to {end_time.isoformat()}")
            if raw_mode:
                self.logger.debug("Reading raw history points (--history-raw)")

            # Read history. read_raw_history() is the only history access asyncua
            # exposes; --history-raw makes that explicit.
            try:
                history_result = await node.read_raw_history(
                    starttime=start_time,
                    endtime=end_time,
                    numvalues=max_values,
                )

                if history_result:
                    self.logger.success(f"Retrieved {len(history_result)} historical values")

                    # Store in results
                    history_data = []

                    # Display values in a table
                    self.logger.display(
                        "+---------------------------+----------------------+--------+"
                    )
                    self.logger.display(
                        "|         Timestamp         |        Value         | Status |"
                    )
                    self.logger.display(
                        "+---------------------------+----------------------+--------+"
                    )

                    for dv in history_result[:50]:  # Limit display to 50
                        timestamp = dv.SourceTimestamp.isoformat() if dv.SourceTimestamp else "N/A"
                        value = str(dv.Value.Value)[:20] if dv.Value else "N/A"
                        status = "Good" if dv.StatusCode.is_good() else str(dv.StatusCode)

                        self.logger.display(f"| {timestamp:25} | {value:20} | {status:6} |")

                        history_data.append(
                            {
                                "timestamp": timestamp,
                                "value": str(dv.Value.Value) if dv.Value else None,
                                "status": str(dv.StatusCode),
                            }
                        )

                    self.logger.display(
                        "+---------------------------+----------------------+--------+"
                    )

                    if len(history_result) > 50:
                        self.logger.display(f"  ... and {len(history_result) - 50} more values")

                    self.results["data"]["history"] = {
                        "node_id": node_id,
                        "node_name": node_name.Name,
                        "start_time": start_time.isoformat(),
                        "end_time": end_time.isoformat(),
                        "count": len(history_result),
                        "values": history_data,
                    }
                else:
                    self.logger.warning("No historical data found in the specified time range")

            except ua.UaStatusCodeError as e:
                self.logger.debug("read history failed: %s", e)
                if "BadHistoryOperationUnsupported" in str(e):
                    self.logger.fail("Server does not support historical data access")
                elif "BadHistoryOperationInvalid" in str(e):
                    self.logger.fail("Invalid history operation for this node")
                elif "BadNotReadable" in str(e):
                    self.logger.fail("Historical data not readable (access denied)")
                else:
                    self.logger.fail(f"History read failed: {e}")
                # The requested history read failed; stamp failure (rc 1).
                self.results["success"] = False
                self.results["error"] = f"History read failed: {e}"

        except Exception as e:
            self.logger.debug("read history failed: %s", e)
            self.logger.fail(f"Error reading history: {e}")
            # The requested history read failed; stamp failure (rc 1).
            self.results["success"] = False
            self.results["error"] = f"Error reading history: {e}"

    async def _dump_historizing_nodes(self):
        """Dump all nodes with historizing enabled."""
        from oida.utils.export_utils import export_data

        self.logger.display("Searching for nodes with historizing enabled...")

        historizing_nodes = []

        async def search(node, depth, parent):
            node_class = await node.read_node_class()
            if node_class != ua.NodeClass.Variable:
                return
            # Check historizing attribute
            historizing = await node.read_attribute(ua.AttributeIds.Historizing)
            if historizing.Value.Value:
                name = await node.read_browse_name()
                historizing_nodes.append(
                    {
                        "node_id": node.nodeid.to_string(),
                        "name": name.Name,
                    }
                )

        await self._walk_address_space(search)

        if historizing_nodes:
            self.logger.success(f"Found {len(historizing_nodes)} nodes with historizing enabled")

            headers = ["NS", "Name", "Node ID"]
            data = []
            for node_info in historizing_nodes:
                ns = (
                    node_info["node_id"].split(";")[0].replace("ns=", "")
                    if "ns=" in node_info["node_id"]
                    else "0"
                )
                data.append([ns, node_info["name"], node_info["node_id"]])

            output_format = getattr(self.args, "format", "console") or "console"
            output_dir = getattr(self.args, "output", None)
            export_data(
                data,
                headers,
                output_format=output_format,
                output_dir=output_dir,
                filename_prefix=f"opcua_historizing_{self.host}",
                title=f"Historizing nodes ({len(historizing_nodes)})",
                logger=self.logger,
            )

            self.results["data"]["historizing_nodes"] = historizing_nodes
        else:
            self.logger.warning("No nodes with historizing enabled found")
