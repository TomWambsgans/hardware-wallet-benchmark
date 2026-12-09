"""APDU transport to a running Speculos (its --apdu-port), with the interface of
host/ledger_hid.Ledger: apdu(cla, ins, p1, p2, data, timeout_s) returns the response data and
raises ApduError on a status word other than 0x9000.

Framing on the TCP port: request = length (u32, big-endian) || APDU; response = length of the
data (u32, big-endian, status word not counted) || data || status word (2 bytes).

    from speculos_apdu import Speculos
    dev = Speculos(port=int(os.environ["SPECULOS_APDU_PORT"]))
"""

from __future__ import annotations

import os
import socket
import struct
import time


class ApduError(Exception):
    def __init__(self, sw: int, data: bytes):
        super().__init__(f"status word 0x{sw:04X}")
        self.sw = sw
        self.data = data


class Speculos:
    def __init__(self, port: int | None = None, host: str = "127.0.0.1", connect_timeout_s: float = 20.0):
        if port is None:
            port = int(os.environ.get("SPECULOS_APDU_PORT", "9999"))
        deadline = time.monotonic() + connect_timeout_s
        while True:
            try:
                self.sock = socket.create_connection((host, port), timeout=2.0)
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise RuntimeError(f"no Speculos APDU server on {host}:{port}") from None
                time.sleep(0.2)

    def close(self):
        self.sock.close()

    def _read(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("Speculos closed the APDU connection (did the app exit or crash?)")
            buf += chunk
        return buf

    def exchange_raw(self, apdu: bytes, timeout_s: float = 5.0) -> bytes:
        """Send one APDU; return data || status word."""
        self.sock.settimeout(timeout_s)
        self.sock.sendall(struct.pack(">I", len(apdu)) + apdu)
        try:
            (n,) = struct.unpack(">I", self._read(4))
            return self._read(n + 2)
        except socket.timeout:
            raise TimeoutError(f"no response within {timeout_s}s") from None

    def apdu(self, cla: int, ins: int, p1: int = 0, p2: int = 0, data: bytes = b"", timeout_s: float = 5.0) -> bytes:
        raw = self.exchange_raw(bytes([cla, ins, p1, p2, len(data)]) + data, timeout_s)
        sw = int.from_bytes(raw[-2:], "big")
        if sw != 0x9000:
            raise ApduError(sw, raw[:-2])
        return raw[:-2]

    def running_app(self) -> tuple[str, str]:
        """B0 01 (handled by the SDK): name and version of the running app."""
        b = self.apdu(0xB0, 0x01)
        n = b[1]
        name = b[2 : 2 + n].decode()
        m = b[2 + n]
        return name, b[3 + n : 3 + n + m].decode()
