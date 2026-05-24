"""JDWP packet constants, encoding, and decoding."""
import struct
from dataclasses import dataclass
from enum import IntEnum


class CmdSet(IntEnum):
    VirtualMachine = 1
    ReferenceType = 2
    ClassType = 3
    ArrayType = 4
    InterfaceType = 5
    Method = 6
    Field = 8
    ObjectReference = 9
    StringReference = 10
    ThreadReference = 11
    ThreadGroupReference = 12
    ArrayReference = 13
    ClassLoaderReference = 14
    EventRequest = 15
    StackFrame = 16
    ClassObjectReference = 17
    Event = 64


class VirtualMachineCmd(IntEnum):
    Version = 1
    ClassesBySignature = 2
    AllClasses = 3
    AllThreads = 4
    Dispose = 6
    IDSizes = 7
    Suspend = 8
    Resume = 9
    AllClassesWithGeneric = 20


class ReferenceTypeCmd(IntEnum):
    Signature = 1
    Fields = 4
    Methods = 5
    GetValues = 6
    Status = 9
    FieldsWithGeneric = 14
    MethodsWithGeneric = 15


class MethodCmd(IntEnum):
    LineTable = 1
    VariableTable = 2
    VariableTableWithGeneric = 5


class ObjectReferenceCmd(IntEnum):
    ReferenceType = 1
    GetValues = 2
    InvokeMethod = 6


class ThreadReferenceCmd(IntEnum):
    Name = 1
    Suspend = 2
    Resume = 3
    Status = 4
    Frames = 6
    SuspendCount = 12


class StackFrameCmd(IntEnum):
    GetValues = 1
    SetValues = 2
    ThisObject = 3


class EventRequestCmd(IntEnum):
    Set = 1
    Clear = 2
    ClearAllBreakpoints = 3


class EventKind(IntEnum):
    SINGLE_STEP = 1
    BREAKPOINT = 2
    THREAD_START = 6
    THREAD_DEATH = 7
    CLASS_PREPARE = 8
    VM_START = 90
    VM_DEATH = 99


class Tag(IntEnum):
    ARRAY = ord('[')
    BYTE = ord('B')
    CHAR = ord('C')
    OBJECT = ord('L')
    FLOAT = ord('F')
    DOUBLE = ord('D')
    INT = ord('I')
    LONG = ord('J')
    SHORT = ord('S')
    VOID = ord('V')
    BOOLEAN = ord('Z')
    STRING = ord('s')
    THREAD = ord('t')
    THREAD_GROUP = ord('g')
    CLASS_LOADER = ord('l')
    CLASS_OBJECT = ord('c')


@dataclass
class IDSizes:
    field_id_size: int = 8
    method_id_size: int = 8
    object_id_size: int = 8
    reference_type_id_size: int = 8
    frame_id_size: int = 8


class PacketBuffer:
    """Read typed values from a JDWP packet body."""

    def __init__(self, data: bytes, id_sizes: IDSizes):
        self._data = data
        self._pos = 0
        self._id_sizes = id_sizes

    def _read(self, n: int) -> bytes:
        if self._pos + n > len(self._data):
            raise ValueError(
                f"Buffer underflow: need {n} at pos {self._pos}, have {len(self._data) - self._pos}"
            )
        chunk = self._data[self._pos : self._pos + n]
        self._pos += n
        return chunk

    def read_byte(self) -> int:
        return struct.unpack(">b", self._read(1))[0]

    def read_ubyte(self) -> int:
        return struct.unpack(">B", self._read(1))[0]

    def read_boolean(self) -> bool:
        return self.read_ubyte() != 0

    def read_short(self) -> int:
        return struct.unpack(">h", self._read(2))[0]

    def read_int(self) -> int:
        return struct.unpack(">i", self._read(4))[0]

    def read_long(self) -> int:
        return struct.unpack(">q", self._read(8))[0]

    def read_string(self) -> str:
        length = self.read_int()
        return self._read(length).decode("utf-8", errors="replace")

    def read_id(self, size: int) -> int:
        data = self._read(size)
        val = 0
        for b in data:
            val = (val << 8) | b
        return val

    def read_object_id(self) -> int:
        return self.read_id(self._id_sizes.object_id_size)

    def read_reference_type_id(self) -> int:
        return self.read_id(self._id_sizes.reference_type_id_size)

    def read_method_id(self) -> int:
        return self.read_id(self._id_sizes.method_id_size)

    def read_field_id(self) -> int:
        return self.read_id(self._id_sizes.field_id_size)

    def read_frame_id(self) -> int:
        return self.read_id(self._id_sizes.frame_id_size)

    def read_thread_id(self) -> int:
        return self.read_object_id()

    def read_value(self) -> tuple:
        tag = self.read_ubyte()
        val = self._read_untagged(tag)
        return tag, val

    def _read_untagged(self, tag: int):
        if tag == Tag.BYTE:
            return self.read_byte()
        if tag == Tag.BOOLEAN:
            return self.read_boolean()
        if tag == Tag.CHAR:
            return struct.unpack(">H", self._read(2))[0]
        if tag == Tag.SHORT:
            return self.read_short()
        if tag == Tag.INT:
            return self.read_int()
        if tag == Tag.LONG:
            return self.read_long()
        if tag == Tag.FLOAT:
            return struct.unpack(">f", self._read(4))[0]
        if tag == Tag.DOUBLE:
            return struct.unpack(">d", self._read(8))[0]
        if tag == Tag.VOID:
            return None
        # All reference types
        return self.read_object_id()


class PacketWriter:
    """Write typed values into a JDWP command packet body."""

    def __init__(self, id_sizes: IDSizes):
        self._buf = bytearray()
        self._id_sizes = id_sizes

    def data(self) -> bytes:
        return bytes(self._buf)

    def write_ubyte(self, v: int):
        self._buf.extend(struct.pack(">B", v))

    def write_boolean(self, v: bool):
        self.write_ubyte(1 if v else 0)

    def write_int(self, v: int):
        self._buf.extend(struct.pack(">i", v))

    def write_long(self, v: int):
        self._buf.extend(struct.pack(">q", v))

    def write_string(self, s: str):
        enc = s.encode("utf-8")
        self.write_int(len(enc))
        self._buf.extend(enc)

    def write_id(self, v: int, size: int):
        self._buf.extend(v.to_bytes(size, byteorder="big", signed=False))

    def write_object_id(self, v: int):
        self.write_id(v, self._id_sizes.object_id_size)

    def write_reference_type_id(self, v: int):
        self.write_id(v, self._id_sizes.reference_type_id_size)

    def write_method_id(self, v: int):
        self.write_id(v, self._id_sizes.method_id_size)

    def write_field_id(self, v: int):
        self.write_id(v, self._id_sizes.field_id_size)

    def write_frame_id(self, v: int):
        self.write_id(v, self._id_sizes.frame_id_size)

    def write_thread_id(self, v: int):
        self.write_object_id(v)

    def write_location(self, type_tag: int, class_id: int, method_id: int, index: int):
        self.write_ubyte(type_tag)
        self.write_reference_type_id(class_id)
        self.write_method_id(method_id)
        self.write_long(index)
