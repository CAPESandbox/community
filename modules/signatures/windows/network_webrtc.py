# Copyright (C) 2026 bartblaze
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

import ast
import ipaddress
import re

from lib.cuckoo.common.abstracts import Signature


STUN_MAGIC_COOKIE = b"\x21\x12\xa4\x42"
INTERNET_FLAG_SECURE = 0x00800000

STUN_ATTRIBUTE_NAMES = {
    0x0001: "MAPPED-ADDRESS",
    0x0006: "USERNAME",
    0x0008: "MESSAGE-INTEGRITY",
    0x0009: "ERROR-CODE",
    0x000A: "UNKNOWN-ATTRIBUTES",
    0x000C: "CHANNEL-NUMBER",
    0x000D: "LIFETIME",
    0x0012: "XOR-PEER-ADDRESS",
    0x0013: "DATA",
    0x0014: "REALM",
    0x0015: "NONCE",
    0x0016: "XOR-RELAYED-ADDRESS",
    0x0019: "REQUESTED-TRANSPORT",
    0x0020: "XOR-MAPPED-ADDRESS",
    0x0024: "PRIORITY",
    0x0025: "USE-CANDIDATE",
    0x8022: "SOFTWARE",
    0x8028: "FINGERPRINT",
    0x8029: "ICE-CONTROLLED",
    0x802A: "ICE-CONTROLLING",
}


def value_to_bytes(value):
    """Best-effort conversion of monitor-captured buffers to bytes."""
    if value is None:
        return b""

    if isinstance(value, bytes):
        return value

    if isinstance(value, bytearray):
        return bytes(value)

    if isinstance(value, (list, tuple)):
        return b"".join(value_to_bytes(item) for item in value)

    if isinstance(value, dict):
        return b"".join(value_to_bytes(item) for item in value.values())

    value = str(value).strip()

    if not value:
        return b""

    # Handle Python-style byte representations, e.g. b'\\x00\\x01...'.
    if value.startswith(("b'", 'b"')):
        try:
            parsed = ast.literal_eval(value)
            if isinstance(parsed, bytes):
                return parsed
        except (SyntaxError, ValueError):
            pass

    # Handle escaped monitor output such as "\\x00\\x01\\x00\\x08".
    if "\\x" in value:
        try:
            return value.encode("utf-8").decode("unicode_escape").encode("latin-1")
        except (UnicodeDecodeError, UnicodeEncodeError):
            pass

    # Handle a pure hexadecimal buffer, with or without separators.
    if re.fullmatch(r"[0-9a-fA-F\s:,-]+", value):
        hex_value = re.sub(r"[^0-9a-fA-F]", "", value)
        if len(hex_value) >= 8 and len(hex_value) % 2 == 0:
            try:
                return bytes.fromhex(hex_value)
            except ValueError:
                pass

    try:
        return value.encode("latin-1")
    except UnicodeEncodeError:
        return value.encode("utf-8", errors="ignore")


def safe_int(value, default=0):
    """Convert decimal or hexadecimal monitor values to integers."""
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return default


def clean_value(value):
    """Avoid emitting empty or monitor-null values."""
    if value is None:
        return ""

    value = str(value).strip()
    if value.lower() in ("", "none", "null", "0x0", "0"):
        return ""

    return value


class NetworkStunTurn(Signature):
    """Detect and parse STUN/TURN packets emitted through Winsock APIs."""

    name = "network_stun_turn"
    description = "Sends STUN/TURN protocol traffic"
    severity = 2
    confidence = 90
    categories = ["network"]
    authors = ["bartblaze"]
    minimum = "2.0"
    evented = True
    ttps = ["T1095"]
    mbcs = ["C0001"]

    filter_apinames = {
        "connect",
        "WSAConnect",
        "ConnectEx",
        "send",
        "sendto",
        "WSASend",
        "WSASendTo",
        "closesocket",
    }

    SOCKET_ARGUMENTS = ("socket", "Socket", "s", "sSocket", "hSocket")
    DESTINATION_ARGUMENTS = (
        "to",
        "name",
        "lpTo",
        "lpName",
        "lpSockaddr",
        "SocketAddress",
    )
    BUFFER_ARGUMENTS = (
        "buffer",
        "Buffer",
        "SendBuffer",
        "buf",
        "lpBuffer",
        "lpBuffers",
        "data",
        "Data",
        "lpData",
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.sockets = {}
        self.stun_messages = []
        self.dtls_messages = []
        self.stun_message_keys = set()
        self.dtls_message_keys = set()

    def _argument(self, call, names):
        for name in names:
            value = self.get_argument(call, name)
            value = clean_value(value)
            if value:
                return value

        return ""

    def _socket(self, call):
        return self._argument(call, self.SOCKET_ARGUMENTS)

    def _destination(self, call):
        ip = self._argument(call, ("ip", "IP"))
        port = self._argument(call, ("port", "Port"))
        if ip:
            return f"{ip}:{port}" if port else ip
        return self._argument(call, self.DESTINATION_ARGUMENTS)

    def _buffers(self, call):
        buffers = []

        for name in self.BUFFER_ARGUMENTS:
            value = self.get_argument(call, name)
            if value is not None:
                buffer_data = value_to_bytes(value)
                if buffer_data:
                    buffers.append(buffer_data)

        return buffers

    @staticmethod
    def _process_id(process):
        return str(process.get("process_id", process.get("pid", "")))

    def _socket_key(self, process, socket):
        if not socket:
            return None

        return (self._process_id(process), socket)

    @staticmethod
    def _process_data(process):
        return {
            "pid": process.get("process_id", process.get("pid", "")),
            "process_name": process.get("process_name", ""),
            "command_line": process.get("command_line", ""),
        }

    @staticmethod
    def _stun_message_name(message_type):
        method = (message_type & 0x000F) | ((message_type & 0x00E0) >> 1) | ((message_type & 0x3E00) >> 2)
        message_class = ((message_type >> 4) & 0x01) | ((message_type >> 7) & 0x02)

        methods = {
            0x001: "Binding",
            0x003: "Allocate",
            0x004: "Refresh",
            0x006: "Send",
            0x007: "Data",
            0x008: "CreatePermission",
            0x009: "ChannelBind",
        }

        classes = {
            0: "Request",
            1: "Indication",
            2: "Success Response",
            3: "Error Response",
        }

        return "{} {}".format(methods.get(method, "Unknown"), classes.get(message_class, "Unknown"))

    @staticmethod
    def _parse_xor_address(value, transaction_id):
        if len(value) < 4:
            return ""

        family = value[1]
        encoded_port = int.from_bytes(value[2:4], "big")
        port = encoded_port ^ 0x2112

        if family == 0x01 and len(value) >= 8:
            encoded_address = bytes(value[index + 4] ^ STUN_MAGIC_COOKIE[index] for index in range(4))
        elif family == 0x02 and len(value) >= 20:
            xor_key = STUN_MAGIC_COOKIE + transaction_id
            encoded_address = bytes(value[index + 4] ^ xor_key[index] for index in range(16))
        else:
            return ""

        try:
            return "{}:{}".format(ipaddress.ip_address(encoded_address), port)
        except ValueError:
            return ""

    def _parse_attributes(self, packet, transaction_id):
        attributes = []
        offset = 20

        while offset + 4 <= len(packet):
            attribute_type = int.from_bytes(packet[offset : offset + 2], "big")
            attribute_length = int.from_bytes(packet[offset + 2 : offset + 4], "big")
            value_start = offset + 4
            value_end = value_start + attribute_length

            if value_end > len(packet):
                break

            value = packet[value_start:value_end]
            attribute = {
                "type": "0x{:04x}".format(attribute_type),
                "name": STUN_ATTRIBUTE_NAMES.get(attribute_type, "UNKNOWN"),
                "length": attribute_length,
            }

            if attribute_type == 0x0001:
                if len(value) >= 8 and value[1] == 0x01:
                    try:
                        address = str(ipaddress.ip_address(value[4:8]))
                        port = int.from_bytes(value[2:4], "big")
                        attribute["address"] = "{}:{}".format(address, port)
                    except ValueError:
                        pass

            elif attribute_type in (0x0012, 0x0016, 0x0020):
                address = self._parse_xor_address(value, transaction_id)
                if address:
                    attribute["address"] = address

            elif attribute_type in (0x0006, 0x0014, 0x8022):
                attribute["value"] = value[:256].decode("utf-8", errors="replace")

            elif attribute_type == 0x0009 and len(value) >= 4:
                error_class = value[2] & 0x07
                error_number = value[3]
                attribute["error_code"] = error_class * 100 + error_number
                attribute["reason"] = value[4:256].decode("utf-8", errors="replace")

            elif attribute_type == 0x0019 and value:
                transports = {
                    6: "TCP",
                    17: "UDP",
                }
                attribute["requested_transport"] = transports.get(value[0], str(value[0]))

            elif attribute_type == 0x0008:
                attribute["message_integrity"] = True

            elif attribute_type == 0x8028:
                attribute["fingerprint"] = True

            attributes.append(attribute)
            offset = value_end + ((4 - attribute_length % 4) % 4)

        return attributes

    def _parse_stun(self, buffer_data):
        for offset in range(0, max(len(buffer_data) - 19, 0)):
            if buffer_data[offset + 4 : offset + 8] != STUN_MAGIC_COOKIE:
                continue

            message_type = int.from_bytes(buffer_data[offset : offset + 2], "big")

            # STUN message types reserve the first two bits as zero.
            if message_type & 0xC000:
                continue

            message_length = int.from_bytes(buffer_data[offset + 2 : offset + 4], "big")

            # STUN message length must be aligned to four bytes.
            if message_length % 4:
                continue

            packet_end = offset + 20 + message_length

            # Require the full STUN message to be present. This avoids parsing
            # arbitrary partial buffers as STUN/TURN traffic.
            if packet_end > len(buffer_data):
                continue

            packet = buffer_data[offset:packet_end]
            transaction_id = packet[8:20]

            return {
                "protocol": "STUN/TURN",
                "message_type": "0x{:04x}".format(message_type),
                "message_name": self._stun_message_name(message_type),
                "declared_length": message_length,
                "captured_length": len(packet),
                "transaction_id": transaction_id.hex(),
                "attributes": self._parse_attributes(packet, transaction_id),
            }

        return None

    @staticmethod
    def _parse_dtls(buffer_data):
        if len(buffer_data) < 13:
            return None

        content_type = buffer_data[0]
        version_major = buffer_data[1]
        version_minor = buffer_data[2]

        # DTLS record content types:
        # 20 = ChangeCipherSpec, 21 = Alert, 22 = Handshake,
        # 23 = Application Data, 24 = Heartbeat.
        if content_type not in (20, 21, 22, 23, 24):
            return None

        # DTLS 1.0 = FE FF, DTLS 1.2 = FE FD, DTLS 1.3 = FE FC.
        if version_major != 0xFE or version_minor not in (0xFC, 0xFD, 0xFF):
            return None

        record_length = int.from_bytes(buffer_data[11:13], "big")
        if record_length == 0 or 13 + record_length > len(buffer_data):
            return None

        versions = {
            0xFC: "DTLS 1.3",
            0xFD: "DTLS 1.2",
            0xFF: "DTLS 1.0",
        }

        content_types = {
            20: "ChangeCipherSpec",
            21: "Alert",
            22: "Handshake",
            23: "Application Data",
            24: "Heartbeat",
        }

        return {
            "protocol": "DTLS",
            "version": versions[version_minor],
            "content_type": content_types[content_type],
            "epoch": int.from_bytes(buffer_data[3:5], "big"),
            "sequence_number": int.from_bytes(buffer_data[5:11], "big"),
            "declared_length": record_length,
            "captured_length": 13 + record_length,
        }

    def on_call(self, call, process):
        api = call["api"]
        socket = self._socket(call)
        socket_key = self._socket_key(process, socket)

        if api in ("connect", "WSAConnect", "ConnectEx"):
            destination = self._destination(call)

            if socket_key and destination:
                self.sockets[socket_key] = destination

            return None

        if api == "closesocket":
            if socket_key:
                self.sockets.pop(socket_key, None)

            return None

        if api not in ("send", "sendto", "WSASend", "WSASendTo"):
            return None

        destination = self._destination(call) or self.sockets.get(socket_key, "")
        process_data = self._process_data(process)

        for buffer_data in self._buffers(call):
            stun_data = self._parse_stun(buffer_data)

            if stun_data:
                event_key = (
                    socket_key,
                    destination,
                    stun_data["message_type"],
                    stun_data["transaction_id"],
                )

                if event_key in self.stun_message_keys:
                    continue

                self.stun_message_keys.add(event_key)
                stun_data.update(
                    {
                        "api": api,
                        "socket": socket,
                        "destination": destination,
                        **process_data,
                    }
                )
                self.stun_messages.append(stun_data)

                if self.pid:
                    self.mark_call()

                continue

            dtls_data = self._parse_dtls(buffer_data)
            if not dtls_data:
                continue

            event_key = (
                socket_key,
                destination,
                dtls_data["content_type"],
                dtls_data["epoch"],
                dtls_data["sequence_number"],
            )

            if event_key in self.dtls_message_keys:
                continue

            self.dtls_message_keys.add(event_key)
            dtls_data.update(
                {
                    "api": api,
                    "socket": socket,
                    "destination": destination,
                    **process_data,
                }
            )
            self.dtls_messages.append(dtls_data)

        return None

    def on_complete(self):
        for message in self.stun_messages:
            self.data.append(message)

        return bool(self.stun_messages)


class NetworkWebRtcIceDtls(NetworkStunTurn):
    """Detect the STUN/TURN and DTLS pattern expected from WebRTC."""

    name = "network_webrtc_ice_dtls"
    description = "Uses STUN/TURN and DTLS traffic consistent with WebRTC"
    severity = 2
    confidence = 85
    categories = ["network"]
    authors = ["bartblaze"]
    minimum = "2.0"
    evented = True
    ttps = ["T1095"]
    mbcs = ["C0001"]

    def on_complete(self):
        stun_socket_keys = set()

        for message in self.stun_messages:
            socket = message.get("socket")
            pid = str(message.get("pid", ""))

            if socket:
                stun_socket_keys.add((pid, socket))

        dtls_socket_keys = set()

        for message in self.dtls_messages:
            socket = message.get("socket")
            pid = str(message.get("pid", ""))

            if socket:
                dtls_socket_keys.add((pid, socket))

        matching_socket_keys = stun_socket_keys.intersection(dtls_socket_keys)
        if not matching_socket_keys:
            return False

        for message in self.stun_messages:
            socket_key = (str(message.get("pid", "")), message.get("socket"))

            if socket_key in matching_socket_keys:
                self.data.append({"stun_turn": message})

        for message in self.dtls_messages:
            socket_key = (str(message.get("pid", "")), message.get("socket"))

            if socket_key in matching_socket_keys:
                self.data.append({"dtls": message})

        return True


class NetworkWebSocket(Signature):
    """Detect outbound WebSocket sessions created through Windows APIs."""

    name = "network_websocket"
    description = "Creates WebSocket connections over WS or WSS"
    severity = 1
    confidence = 95
    categories = ["network"]
    authors = ["bartblaze"]
    minimum = "2.0"
    evented = True
    ttps = ["T1071.001"]
    mbcs = ["C0002"]

    filter_apinames = {
        "InternetConnectA",
        "InternetConnectW",
        "HttpOpenRequestA",
        "HttpOpenRequestW",
        "HttpAddRequestHeadersA",
        "HttpAddRequestHeadersW",
        "HttpSendRequestA",
        "HttpSendRequestW",
        "WinHttpConnect",
        "WinHttpOpenRequest",
        "WinHttpAddRequestHeaders",
        "WinHttpSendRequest",
        "WinHttpWebSocketCompleteUpgrade",
        "WinHttpWebSocketSend",
        "WinHttpWebSocketReceive",
        "WinHttpWebSocketClose",
    }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.connections = {}
        self.requests = {}
        self.websockets = []
        self.websocket_keys = set()

    def _argument(self, call, names):
        for name in names:
            value = self.get_argument(call, name)
            value = clean_value(value)
            if value:
                return value

        return ""

    @staticmethod
    def _return_handle(call):
        return clean_value(call.get("return", ""))

    @staticmethod
    def _is_secure(flags):
        return bool(safe_int(flags) & INTERNET_FLAG_SECURE)

    @staticmethod
    def _headers_indicate_websocket(headers):
        headers = headers.lower()

        return (
            "upgrade: websocket" in headers
            or "upgrade:websocket" in headers
            or "sec-websocket-key:" in headers
            or "sec-websocket-version:" in headers
        )

    @staticmethod
    def _process_id(process):
        return str(process.get("process_id", process.get("pid", "")))

    def _handle_key(self, process, handle):
        if not handle:
            return None

        return (self._process_id(process), handle)

    @staticmethod
    def _process_data(process):
        return {
            "pid": process.get("process_id", process.get("pid", "")),
            "process_name": process.get("process_name", ""),
            "command_line": process.get("command_line", ""),
        }

    def _add_headers(self, request_key, headers):
        if request_key and headers:
            self.requests.setdefault(request_key, {}).setdefault("headers", []).append(headers)

    def _record_websocket(self, request_key, api, process, confirmed):
        request = self.requests.get(request_key, {})
        connection = self.connections.get(request.get("connection"), {})

        host = connection.get("host", "")
        port = connection.get("port", "")
        secure = request.get("secure", False)
        headers = "\n".join(request.get("headers", []))

        if not host:
            return

        if not confirmed and not self._headers_indicate_websocket(headers):
            return

        scheme = "wss" if secure else "ws"
        default_port = "443" if secure else "80"
        port = port or default_port

        uri = request.get("uri", "/")
        if not uri.startswith("/"):
            uri = "/{}".format(uri)

        if port == default_port:
            url = "{}://{}{}".format(scheme, host, uri)
        else:
            url = "{}://{}:{}{}".format(scheme, host, port, uri)

        entry = {
            "url": url,
            "host": host,
            "port": port,
            "uri": uri,
            "method": request.get("method", "GET"),
            "api": api,
            "confirmed_upgrade": confirmed,
            "headers": headers,
            **self._process_data(process),
        }

        entry_key = (
            entry["pid"],
            entry["url"],
            entry["method"],
            entry["confirmed_upgrade"],
        )

        if entry_key in self.websocket_keys:
            return

        self.websocket_keys.add(entry_key)
        self.websockets.append(entry)

        if self.pid:
            self.mark_call()

    def on_call(self, call, process):
        api = call["api"]

        if api in ("InternetConnectA", "InternetConnectW", "WinHttpConnect"):
            host = self._argument(call, ("ServerName", "pswzServerName"))
            port = self._argument(call, ("ServerPort", "nServerPort"))
            handle = self._return_handle(call)
            handle_key = self._handle_key(process, handle)

            if handle_key and host:
                self.connections[handle_key] = {
                    "host": host,
                    "port": port,
                }

            return None

        if api in ("HttpOpenRequestA", "HttpOpenRequestW", "WinHttpOpenRequest"):
            connection_handle = self._argument(call, ("InternetHandle", "hConnect"))
            connection_key = self._handle_key(process, connection_handle)
            method = self._argument(call, ("Verb", "pwszVerb")) or "GET"
            uri = self._argument(call, ("ObjectName", "pwszObjectName", "Path")) or "/"
            flags = self._argument(call, ("Flags", "dwFlags"))
            request_handle = self._return_handle(call)
            request_key = self._handle_key(process, request_handle)

            if request_key:
                self.requests[request_key] = {
                    "connection": connection_key,
                    "method": method,
                    "uri": uri,
                    "secure": self._is_secure(flags),
                    "headers": [],
                }

            return None

        if api in (
            "HttpAddRequestHeadersA",
            "HttpAddRequestHeadersW",
            "WinHttpAddRequestHeaders",
        ):
            request_handle = self._argument(call, ("RequestHandle", "InternetHandle", "hRequest"))
            request_key = self._handle_key(process, request_handle)
            headers = self._argument(call, ("Headers", "lpszHeaders", "pwszHeaders"))

            self._add_headers(request_key, headers)

            return None

        if api in (
            "HttpSendRequestA",
            "HttpSendRequestW",
            "WinHttpSendRequest",
        ):
            request_handle = self._argument(call, ("RequestHandle", "InternetHandle", "hRequest"))
            request_key = self._handle_key(process, request_handle)
            headers = self._argument(call, ("Headers", "lpszHeaders", "pwszHeaders"))

            self._add_headers(request_key, headers)

            # WinINet has no equivalent of WinHttpWebSocketCompleteUpgrade, and
            # Capemon may not hook WinHttpWebSocketCompleteUpgrade yet. Record
            # unconfirmed WebSocket Upgrade requests when headers indicate WS.
            self._record_websocket(request_key, api, process, confirmed=False)

            return None

        if api == "WinHttpWebSocketCompleteUpgrade":
            request_handle = self._argument(call, ("hRequest", "InternetHandle"))
            request_key = self._handle_key(process, request_handle)
            websocket_handle = self._return_handle(call)

            if websocket_handle:
                self._record_websocket(request_key, api, process, confirmed=True)

            return None

        return None

    def on_complete(self):
        for websocket in self.websockets:
            self.data.append(websocket)

        return bool(self.websockets)

