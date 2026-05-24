"""Low-level JDWP TCP connection with packet framing and async dispatch."""
import socket
import struct
import threading
from typing import Callable

from .protocol import IDSizes, PacketBuffer

HANDSHAKE = b"JDWP-Handshake"


class JDWPError(Exception):
    """Raised when the JVM returns a non-zero error code."""

    ERROR_NAMES = {
        10: "INVALID_THREAD",
        20: "INVALID_THREAD_GROUP",
        21: "INVALID_PRIORITY",
        22: "THREAD_NOT_SUSPENDED",
        23: "THREAD_SUSPENDED",
        30: "INVALID_OBJECT",
        40: "INVALID_CLASS",
        41: "CLASS_NOT_PREPARED",
        50: "INVALID_METHODID",
        60: "INVALID_LOCATION",
        70: "INVALID_FIELDID",
        100: "INVALID_FRAMEID",
        101: "NO_MORE_FRAMES",
        102: "OPAQUE_FRAME",
        103: "NOT_CURRENT_FRAME",
        104: "TYPE_MISMATCH",
        105: "INVALID_SLOT",
        110: "DUPLICATE",
        111: "NOT_IMPLEMENTED",
        500: "NULL_POINTER",
        502: "ABSENT_INFORMATION",
        503: "INVALID_EVENT_TYPE",
        504: "ILLEGAL_ARGUMENT",
        900: "OUT_OF_MEMORY",
        902: "ACCESS_DENIED",
        900: "VM_DEAD",
    }

    def __init__(self, code: int):
        name = self.ERROR_NAMES.get(code, f"ERROR_{code}")
        super().__init__(f"JDWP {name} (code={code})")
        self.code = code


class JDWPConnection:
    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port
        self._sock: socket.socket | None = None
        self._id_counter = 0
        self._lock = threading.Lock()
        self._pending: dict[int, tuple[threading.Event, dict]] = {}
        self._event_handlers: list[Callable] = []
        self._connected = False
        self.id_sizes = IDSizes()

    def connect(self, timeout: float = 10.0):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.settimeout(timeout)
        try:
            self._sock.connect((self.host, self.port))
        except OSError as e:
            raise ConnectionError(f"Cannot connect to {self.host}:{self.port} — {e}") from e
        self._sock.settimeout(None)

        self._sock.sendall(HANDSHAKE)
        resp = self._recv_exactly(len(HANDSHAKE))
        if resp != HANDSHAKE:
            raise RuntimeError(f"Bad JDWP handshake: {resp!r}")

        self._connected = True
        t = threading.Thread(target=self._reader, daemon=True, name="jdwp-reader")
        t.start()

        self.id_sizes = self._fetch_id_sizes()

    def disconnect(self):
        self._connected = False
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None

    def add_event_handler(self, handler: Callable):
        """Register a callback(cmd_set, cmd, data) for unsolicited JVM events."""
        self._event_handlers.append(handler)

    def send_command(
        self, cmd_set: int, cmd: int, data: bytes = b"", timeout: float = 30.0
    ) -> bytes:
        if not self._connected:
            raise RuntimeError("Not connected to JVM")

        pkt_id = self._next_id()
        length = 11 + len(data)
        header = struct.pack(">II", length, pkt_id) + bytes([0, cmd_set, cmd])

        event = threading.Event()
        storage: dict = {}
        with self._lock:
            self._pending[pkt_id] = (event, storage)

        self._sock.sendall(header + data)

        if not event.wait(timeout=timeout):
            with self._lock:
                self._pending.pop(pkt_id, None)
            raise TimeoutError(f"JDWP {cmd_set}.{cmd} timed out after {timeout}s")

        if storage["error"] == -1:
            raise ConnectionError("JDWP connection lost while waiting for reply")
        if storage["error"] != 0:
            raise JDWPError(storage["error"])

        return storage["data"]

    # ── internals ─────────────────────────────────────────────────────────────

    def _recv_exactly(self, n: int) -> bytes:
        data = bytearray()
        while len(data) < n:
            chunk = self._sock.recv(n - len(data))
            if not chunk:
                raise ConnectionError("JDWP connection closed by JVM")
            data.extend(chunk)
        return bytes(data)

    def _next_id(self) -> int:
        with self._lock:
            self._id_counter += 1
            return self._id_counter

    def _reader(self):
        try:
            while self._connected:
                header = self._recv_exactly(11)
                length = struct.unpack(">I", header[0:4])[0]
                pkt_id = struct.unpack(">I", header[4:8])[0]
                flags = header[8]

                body_len = length - 11
                body = self._recv_exactly(body_len) if body_len > 0 else b""

                if flags & 0x80:  # Reply
                    error_code = struct.unpack(">H", header[9:11])[0]
                    with self._lock:
                        pending = self._pending.pop(pkt_id, None)
                    if pending:
                        ev, storage = pending
                        storage["error"] = error_code
                        storage["data"] = body
                        ev.set()
                else:  # Unsolicited command/event from JVM
                    cmd_set = header[9]
                    cmd = header[10]
                    for handler in self._event_handlers:
                        try:
                            handler(cmd_set, cmd, body)
                        except Exception:
                            pass
        except Exception:
            pass
        finally:
            # Wake any still-pending requests
            with self._lock:
                items = list(self._pending.items())
                self._pending.clear()
            for _, (ev, storage) in items:
                storage["error"] = -1
                storage["data"] = b""
                ev.set()

    def _fetch_id_sizes(self) -> IDSizes:
        data = self.send_command(1, 7)  # VirtualMachine.IDSizes
        buf = PacketBuffer(data, IDSizes())
        return IDSizes(
            field_id_size=buf.read_int(),
            method_id_size=buf.read_int(),
            object_id_size=buf.read_int(),
            reference_type_id_size=buf.read_int(),
            frame_id_size=buf.read_int(),
        )
