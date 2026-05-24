"""High-level JDWP operations built on top of JDWPConnection."""
from dataclasses import dataclass, field

from .connection import JDWPConnection, JDWPError
from .protocol import (
    CmdSet,
    EventKind,
    EventRequestCmd,
    IDSizes,
    MethodCmd,
    ObjectReferenceCmd,
    PacketBuffer,
    PacketWriter,
    ReferenceTypeCmd,
    StackFrameCmd,
    Tag,
    ThreadReferenceCmd,
    VirtualMachineCmd,
)


@dataclass
class JVMVersion:
    description: str
    jdwp_major: int
    jdwp_minor: int
    vm_version: str
    vm_name: str


@dataclass
class ThreadInfo:
    thread_id: int
    name: str
    status: str
    suspend_count: int


@dataclass
class FrameInfo:
    frame_id: int
    class_id: int
    method_id: int
    code_index: int
    class_signature: str = ""
    method_name: str = ""


@dataclass
class ClassInfo:
    ref_type_id: int
    signature: str
    status: int
    ref_type_tag: int = 1


@dataclass
class FieldInfo:
    field_id: int
    name: str
    signature: str
    mod_bits: int


@dataclass
class MethodInfo:
    method_id: int
    name: str
    signature: str
    mod_bits: int


@dataclass
class VariableInfo:
    code_index: int
    name: str
    signature: str
    length: int
    slot: int
    generic_signature: str = ""


class JDWPClient:
    def __init__(self, conn: JDWPConnection):
        self._conn = conn

    def _buf(self, data: bytes) -> PacketBuffer:
        return PacketBuffer(data, self._conn.id_sizes)

    def _writer(self) -> PacketWriter:
        return PacketWriter(self._conn.id_sizes)

    def _cmd(self, cmd_set: int, cmd: int, data: bytes = b"") -> bytes:
        return self._conn.send_command(cmd_set, cmd, data)

    # ── VirtualMachine ────────────────────────────────────────────────────────

    def version(self) -> JVMVersion:
        buf = self._buf(self._cmd(CmdSet.VirtualMachine, VirtualMachineCmd.Version))
        return JVMVersion(
            description=buf.read_string(),
            jdwp_major=buf.read_int(),
            jdwp_minor=buf.read_int(),
            vm_version=buf.read_string(),
            vm_name=buf.read_string(),
        )

    def all_threads(self) -> list[int]:
        buf = self._buf(self._cmd(CmdSet.VirtualMachine, VirtualMachineCmd.AllThreads))
        count = buf.read_int()
        return [buf.read_thread_id() for _ in range(count)]

    def all_classes(self) -> list[ClassInfo]:
        buf = self._buf(
            self._cmd(CmdSet.VirtualMachine, VirtualMachineCmd.AllClassesWithGeneric)
        )
        count = buf.read_int()
        classes = []
        for _ in range(count):
            ref_type_tag = buf.read_ubyte()
            ref_type_id = buf.read_reference_type_id()
            signature = buf.read_string()
            _generic = buf.read_string()
            status = buf.read_int()
            classes.append(ClassInfo(ref_type_id, signature, status, ref_type_tag))
        return classes

    def classes_by_signature(self, signature: str) -> list[ClassInfo]:
        w = self._writer()
        w.write_string(signature)
        buf = self._buf(
            self._cmd(CmdSet.VirtualMachine, VirtualMachineCmd.ClassesBySignature, w.data())
        )
        count = buf.read_int()
        classes = []
        for _ in range(count):
            ref_type_tag = buf.read_ubyte()
            ref_type_id = buf.read_reference_type_id()
            status = buf.read_int()
            classes.append(ClassInfo(ref_type_id, signature, status, ref_type_tag))
        return classes

    def suspend_all(self):
        self._cmd(CmdSet.VirtualMachine, VirtualMachineCmd.Suspend)

    def resume_all(self):
        self._cmd(CmdSet.VirtualMachine, VirtualMachineCmd.Resume)

    # ── ReferenceType ─────────────────────────────────────────────────────────

    def signature(self, ref_type_id: int) -> str:
        w = self._writer()
        w.write_reference_type_id(ref_type_id)
        buf = self._buf(
            self._cmd(CmdSet.ReferenceType, ReferenceTypeCmd.Signature, w.data())
        )
        return buf.read_string()

    def fields(self, ref_type_id: int) -> list[FieldInfo]:
        w = self._writer()
        w.write_reference_type_id(ref_type_id)
        buf = self._buf(
            self._cmd(CmdSet.ReferenceType, ReferenceTypeCmd.FieldsWithGeneric, w.data())
        )
        count = buf.read_int()
        result = []
        for _ in range(count):
            fid = buf.read_field_id()
            name = buf.read_string()
            sig = buf.read_string()
            _generic = buf.read_string()
            mod_bits = buf.read_int()
            result.append(FieldInfo(fid, name, sig, mod_bits))
        return result

    def methods(self, ref_type_id: int) -> list[MethodInfo]:
        w = self._writer()
        w.write_reference_type_id(ref_type_id)
        buf = self._buf(
            self._cmd(CmdSet.ReferenceType, ReferenceTypeCmd.MethodsWithGeneric, w.data())
        )
        count = buf.read_int()
        result = []
        for _ in range(count):
            mid = buf.read_method_id()
            name = buf.read_string()
            sig = buf.read_string()
            _generic = buf.read_string()
            mod_bits = buf.read_int()
            result.append(MethodInfo(mid, name, sig, mod_bits))
        return result

    def get_static_values(self, ref_type_id: int, field_ids: list[int]) -> list:
        w = self._writer()
        w.write_reference_type_id(ref_type_id)
        w.write_int(len(field_ids))
        for fid in field_ids:
            w.write_field_id(fid)
        buf = self._buf(
            self._cmd(CmdSet.ReferenceType, ReferenceTypeCmd.GetValues, w.data())
        )
        count = buf.read_int()
        return [buf.read_value() for _ in range(count)]

    # ── ThreadReference ───────────────────────────────────────────────────────

    def thread_name(self, thread_id: int) -> str:
        w = self._writer()
        w.write_thread_id(thread_id)
        buf = self._buf(
            self._cmd(CmdSet.ThreadReference, ThreadReferenceCmd.Name, w.data())
        )
        return buf.read_string()

    def thread_status(self, thread_id: int) -> tuple[int, int]:
        w = self._writer()
        w.write_thread_id(thread_id)
        buf = self._buf(
            self._cmd(CmdSet.ThreadReference, ThreadReferenceCmd.Status, w.data())
        )
        return buf.read_int(), buf.read_int()

    def thread_suspend_count(self, thread_id: int) -> int:
        w = self._writer()
        w.write_thread_id(thread_id)
        buf = self._buf(
            self._cmd(CmdSet.ThreadReference, ThreadReferenceCmd.SuspendCount, w.data())
        )
        return buf.read_int()

    def suspend_thread(self, thread_id: int):
        w = self._writer()
        w.write_thread_id(thread_id)
        self._cmd(CmdSet.ThreadReference, ThreadReferenceCmd.Suspend, w.data())

    def resume_thread(self, thread_id: int):
        w = self._writer()
        w.write_thread_id(thread_id)
        self._cmd(CmdSet.ThreadReference, ThreadReferenceCmd.Resume, w.data())

    def thread_frames(
        self, thread_id: int, start_frame: int = 0, length: int = -1
    ) -> list[FrameInfo]:
        w = self._writer()
        w.write_thread_id(thread_id)
        w.write_int(start_frame)
        w.write_int(length)
        buf = self._buf(
            self._cmd(CmdSet.ThreadReference, ThreadReferenceCmd.Frames, w.data())
        )
        count = buf.read_int()
        frames = []
        for _ in range(count):
            frame_id = buf.read_frame_id()
            type_tag = buf.read_ubyte()
            class_id = buf.read_reference_type_id()
            method_id = buf.read_method_id()
            code_index = buf.read_long()
            frames.append(FrameInfo(frame_id, class_id, method_id, code_index))
        return frames

    # ── StackFrame ────────────────────────────────────────────────────────────

    def frame_get_values(
        self, thread_id: int, frame_id: int, slots: list[tuple[int, int]]
    ) -> list:
        """Get local variable values. slots is a list of (slot_index, tag)."""
        w = self._writer()
        w.write_thread_id(thread_id)
        w.write_frame_id(frame_id)
        w.write_int(len(slots))
        for slot, tag in slots:
            w.write_int(slot)
            w.write_ubyte(tag)
        buf = self._buf(
            self._cmd(CmdSet.StackFrame, StackFrameCmd.GetValues, w.data())
        )
        count = buf.read_int()
        return [buf.read_value() for _ in range(count)]

    def frame_this_object(self, thread_id: int, frame_id: int) -> tuple:
        w = self._writer()
        w.write_thread_id(thread_id)
        w.write_frame_id(frame_id)
        buf = self._buf(
            self._cmd(CmdSet.StackFrame, StackFrameCmd.ThisObject, w.data())
        )
        return buf.read_value()

    # ── Method ────────────────────────────────────────────────────────────────

    def variable_table(
        self, ref_type_id: int, method_id: int
    ) -> list[VariableInfo]:
        w = self._writer()
        w.write_reference_type_id(ref_type_id)
        w.write_method_id(method_id)
        buf = self._buf(
            self._cmd(CmdSet.Method, MethodCmd.VariableTableWithGeneric, w.data())
        )
        _arg_cnt = buf.read_int()
        count = buf.read_int()
        result = []
        for _ in range(count):
            code_index = buf.read_long()
            name = buf.read_string()
            sig = buf.read_string()
            generic_sig = buf.read_string()
            length = buf.read_int()
            slot = buf.read_int()
            result.append(VariableInfo(code_index, name, sig, length, slot, generic_sig))
        return result

    def line_table(
        self, ref_type_id: int, method_id: int
    ) -> list[tuple[int, int]]:
        """Returns list of (code_index, line_number) pairs."""
        w = self._writer()
        w.write_reference_type_id(ref_type_id)
        w.write_method_id(method_id)
        buf = self._buf(
            self._cmd(CmdSet.Method, MethodCmd.LineTable, w.data())
        )
        _start = buf.read_long()
        _end = buf.read_long()
        count = buf.read_int()
        return [(buf.read_long(), buf.read_int()) for _ in range(count)]

    # ── ObjectReference ───────────────────────────────────────────────────────

    def object_get_values(self, object_id: int, field_ids: list[int]) -> list:
        w = self._writer()
        w.write_object_id(object_id)
        w.write_int(len(field_ids))
        for fid in field_ids:
            w.write_field_id(fid)
        buf = self._buf(
            self._cmd(CmdSet.ObjectReference, ObjectReferenceCmd.GetValues, w.data())
        )
        count = buf.read_int()
        return [buf.read_value() for _ in range(count)]

    def object_reference_type(self, object_id: int) -> tuple[int, int]:
        """Returns (ref_type_tag, ref_type_id)."""
        w = self._writer()
        w.write_object_id(object_id)
        buf = self._buf(
            self._cmd(CmdSet.ObjectReference, ObjectReferenceCmd.ReferenceType, w.data())
        )
        return buf.read_ubyte(), buf.read_reference_type_id()

    # ── StringReference ───────────────────────────────────────────────────────

    def string_value(self, string_id: int) -> str:
        w = self._writer()
        w.write_object_id(string_id)
        buf = self._buf(self._cmd(10, 1, w.data()))  # StringReference.Value
        return buf.read_string()

    # ── EventRequest ──────────────────────────────────────────────────────────

    def set_breakpoint(
        self,
        class_id: int,
        method_id: int,
        code_index: int,
        type_tag: int = 1,
    ) -> int:
        """Set a breakpoint; returns the event request ID."""
        w = self._writer()
        w.write_ubyte(EventKind.BREAKPOINT)
        w.write_ubyte(2)  # SUSPEND_ALL
        w.write_int(1)    # one modifier
        w.write_ubyte(7)  # LocationOnly modifier
        w.write_location(type_tag, class_id, method_id, code_index)
        buf = self._buf(
            self._cmd(CmdSet.EventRequest, EventRequestCmd.Set, w.data())
        )
        return buf.read_int()

    def clear_event_request(self, event_kind: int, request_id: int):
        w = self._writer()
        w.write_ubyte(event_kind)
        w.write_int(request_id)
        self._cmd(CmdSet.EventRequest, EventRequestCmd.Clear, w.data())

    # ── High-level helpers ────────────────────────────────────────────────────

    def get_thread_info(self, thread_id: int) -> ThreadInfo:
        name = self.thread_name(thread_id)
        status_code, suspend_status = self.thread_status(thread_id)
        suspend_count = self.thread_suspend_count(thread_id)
        names = {0: "ZOMBIE", 1: "RUNNING", 2: "SLEEPING", 3: "MONITOR", 4: "WAIT"}
        status_str = names.get(status_code, f"UNKNOWN({status_code})")
        if suspend_status & 1:
            status_str += " (SUSPENDED)"
        return ThreadInfo(thread_id, name, status_str, suspend_count)

    def resolve_frame(self, frame: FrameInfo) -> FrameInfo:
        """Fill in class_signature and method_name on a FrameInfo in-place."""
        try:
            frame.class_signature = self.signature(frame.class_id)
        except JDWPError:
            frame.class_signature = f"<ref:{frame.class_id:#x}>"
        try:
            for m in self.methods(frame.class_id):
                if m.method_id == frame.method_id:
                    frame.method_name = m.name + m.signature
                    break
            else:
                frame.method_name = f"<method:{frame.method_id:#x}>"
        except JDWPError:
            frame.method_name = f"<method:{frame.method_id:#x}>"
        return frame

    def sig_to_display(self, sig: str) -> str:
        """Convert a JVM type descriptor to a readable Java type name."""
        primitives = {
            "B": "byte", "C": "char", "D": "double", "F": "float",
            "I": "int", "J": "long", "S": "short", "Z": "boolean", "V": "void",
        }
        if not sig:
            return sig
        if sig in primitives:
            return primitives[sig]
        if sig.startswith("L") and sig.endswith(";"):
            return sig[1:-1].replace("/", ".")
        if sig.startswith("["):
            return self.sig_to_display(sig[1:]) + "[]"
        return sig

    def value_to_display(self, tag: int, val) -> str:
        """Format a (tag, value) pair as a readable string."""
        if tag == Tag.VOID:
            return "void"
        if tag == Tag.BOOLEAN:
            return "true" if val else "false"
        if tag in (Tag.BYTE, Tag.CHAR, Tag.SHORT, Tag.INT, Tag.LONG, Tag.FLOAT, Tag.DOUBLE):
            return str(val)
        if tag == Tag.STRING:
            try:
                return f'"{self.string_value(val)}"'
            except JDWPError:
                return f"<String@{val:#x}>"
        # Reference types
        if val == 0:
            return "null"
        try:
            _, ref_type_id = self.object_reference_type(val)
            sig = self.signature(ref_type_id)
            return f"<{self.sig_to_display(sig)}@{val:#x}>"
        except JDWPError:
            return f"<object@{val:#x}>"
