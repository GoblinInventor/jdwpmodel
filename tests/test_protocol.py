"""Tests for JDWP packet encoding/decoding (no JVM required)."""
import struct
import pytest

from jdwp_mcp.protocol import IDSizes, PacketBuffer, PacketWriter, Tag


DEFAULT = IDSizes(
    field_id_size=8,
    method_id_size=8,
    object_id_size=8,
    reference_type_id_size=8,
    frame_id_size=8,
)
SMALL = IDSizes(
    field_id_size=4,
    method_id_size=4,
    object_id_size=4,
    reference_type_id_size=4,
    frame_id_size=4,
)


class TestPacketWriter:
    def _w(self, sizes=DEFAULT):
        return PacketWriter(sizes)

    def test_write_int_roundtrip(self):
        w = self._w()
        w.write_int(-1)
        w.write_int(0)
        w.write_int(2**31 - 1)
        buf = PacketBuffer(w.data(), DEFAULT)
        assert buf.read_int() == -1
        assert buf.read_int() == 0
        assert buf.read_int() == 2**31 - 1

    def test_write_long_roundtrip(self):
        w = self._w()
        w.write_long(0)
        w.write_long(-1)
        w.write_long(2**63 - 1)
        buf = PacketBuffer(w.data(), DEFAULT)
        assert buf.read_long() == 0
        assert buf.read_long() == -1
        assert buf.read_long() == 2**63 - 1

    def test_write_string_roundtrip(self):
        w = self._w()
        w.write_string("hello, JVM!")
        w.write_string("")
        w.write_string("Lcom/example/Foo;")
        buf = PacketBuffer(w.data(), DEFAULT)
        assert buf.read_string() == "hello, JVM!"
        assert buf.read_string() == ""
        assert buf.read_string() == "Lcom/example/Foo;"

    def test_write_boolean(self):
        w = self._w()
        w.write_boolean(True)
        w.write_boolean(False)
        buf = PacketBuffer(w.data(), DEFAULT)
        assert buf.read_boolean() is True
        assert buf.read_boolean() is False

    def test_write_object_id_8byte(self):
        w = self._w(DEFAULT)
        w.write_object_id(0xDEADBEEFCAFEBABE)
        buf = PacketBuffer(w.data(), DEFAULT)
        assert buf.read_object_id() == 0xDEADBEEFCAFEBABE

    def test_write_object_id_4byte(self):
        w = self._w(SMALL)
        w.write_object_id(0xDEADBEEF)
        buf = PacketBuffer(w.data(), SMALL)
        assert buf.read_object_id() == 0xDEADBEEF

    def test_write_location(self):
        w = self._w()
        w.write_location(1, 0xABCD, 0x1234, 42)
        buf = PacketBuffer(w.data(), DEFAULT)
        assert buf.read_ubyte() == 1
        assert buf.read_reference_type_id() == 0xABCD
        assert buf.read_method_id() == 0x1234
        assert buf.read_long() == 42


class TestPacketBuffer:
    def test_read_value_int(self):
        data = bytes([Tag.INT]) + struct.pack(">i", 999)
        buf = PacketBuffer(data, DEFAULT)
        tag, val = buf.read_value()
        assert tag == Tag.INT
        assert val == 999

    def test_read_value_string_ref(self):
        oid = 0x000000000000ABCD
        data = bytes([Tag.STRING]) + oid.to_bytes(8, "big")
        buf = PacketBuffer(data, DEFAULT)
        tag, val = buf.read_value()
        assert tag == Tag.STRING
        assert val == oid

    def test_read_value_boolean_true(self):
        data = bytes([Tag.BOOLEAN, 1])
        buf = PacketBuffer(data, DEFAULT)
        tag, val = buf.read_value()
        assert tag == Tag.BOOLEAN
        assert val is True

    def test_read_value_null_object(self):
        data = bytes([Tag.OBJECT]) + (0).to_bytes(8, "big")
        buf = PacketBuffer(data, DEFAULT)
        tag, val = buf.read_value()
        assert tag == Tag.OBJECT
        assert val == 0

    def test_buffer_underflow(self):
        buf = PacketBuffer(b"\x01\x02", DEFAULT)
        with pytest.raises(ValueError, match="underflow"):
            buf.read_int()

    def test_id_sizes_respected(self):
        # Write with 4-byte IDs and read back
        oid = 0x00001234
        data = oid.to_bytes(4, "big")
        buf = PacketBuffer(data, SMALL)
        assert buf.read_object_id() == oid


class TestSigToDisplay:
    """Test the signature->display helper via a minimal client shim."""

    def _sig(self, sig: str) -> str:
        from unittest.mock import MagicMock
        from jdwp_mcp.client import JDWPClient
        conn = MagicMock()
        conn.id_sizes = DEFAULT
        return JDWPClient(conn).sig_to_display(sig)

    def test_primitive(self):
        assert self._sig("I") == "int"
        assert self._sig("Z") == "boolean"
        assert self._sig("J") == "long"
        assert self._sig("V") == "void"

    def test_object(self):
        assert self._sig("Ljava/lang/String;") == "java.lang.String"
        assert self._sig("Lcom/example/Foo;") == "com.example.Foo"

    def test_array(self):
        assert self._sig("[I") == "int[]"
        assert self._sig("[Ljava/lang/String;") == "java.lang.String[]"
        assert self._sig("[[B") == "byte[][]"
