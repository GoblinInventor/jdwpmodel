"""MCP server exposing JDWP tools for AI agents."""
from mcp.server.fastmcp import FastMCP

from .client import JDWPClient
from .connection import JDWPConnection, JDWPError
from .protocol import EventKind, Tag

mcp = FastMCP("jdwp-mcp", instructions=(
    "Tools for inspecting and controlling a live JVM via the Java Debug Wire Protocol (JDWP). "
    "Start by calling connect_jvm. Most frame/variable tools require the target thread to be "
    "suspended first (use suspend_thread or suspend_all_threads)."
))

_conn: JDWPConnection | None = None
_client: JDWPClient | None = None


def _get() -> JDWPClient:
    if _client is None:
        raise RuntimeError("Not connected. Call connect_jvm first.")
    return _client


# ── Connection management ─────────────────────────────────────────────────────

@mcp.tool()
def connect_jvm(host: str = "localhost", port: int = 5005) -> str:
    """Connect to a JVM that was started with JDWP enabled.

    Start the JVM with:
      -agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=5005
    """
    global _conn, _client
    if _conn:
        try:
            _conn.disconnect()
        except Exception:
            pass
    _conn = JDWPConnection(host, port)
    _conn.connect()
    _client = JDWPClient(_conn)
    v = _client.version()
    sizes = _conn.id_sizes
    return (
        f"Connected to {v.vm_name} {v.vm_version}\n"
        f"JDWP {v.jdwp_major}.{v.jdwp_minor}  "
        f"objectIDSize={sizes.object_id_size}  frameIDSize={sizes.frame_id_size}\n"
        f"{v.description}"
    )


@mcp.tool()
def disconnect_jvm() -> str:
    """Disconnect from the JVM."""
    global _conn, _client
    if not _conn:
        return "Not connected."
    _conn.disconnect()
    _conn = None
    _client = None
    return "Disconnected."


# ── VM-level operations ───────────────────────────────────────────────────────

@mcp.tool()
def jvm_version() -> str:
    """Return JVM name, version, and JDWP protocol version."""
    c = _get()
    v = c.version()
    return f"{v.vm_name} {v.vm_version} (JDWP {v.jdwp_major}.{v.jdwp_minor})\n{v.description}"


@mcp.tool()
def suspend_all_threads() -> str:
    """Suspend all threads in the JVM (increments each thread's suspend count)."""
    _get().suspend_all()
    return "All threads suspended."


@mcp.tool()
def resume_all_threads() -> str:
    """Resume all threads in the JVM (decrements each thread's suspend count)."""
    _get().resume_all()
    return "All threads resumed."


# ── Thread operations ─────────────────────────────────────────────────────────

@mcp.tool()
def list_threads() -> str:
    """List all threads with their IDs, names, and status."""
    c = _get()
    thread_ids = c.all_threads()
    lines = [f"Threads ({len(thread_ids)}):"]
    for tid in thread_ids:
        try:
            info = c.get_thread_info(tid)
            lines.append(
                f"  {info.thread_id:#018x}  {info.name:<40} {info.status}"
                + (f"  (suspended×{info.suspend_count})" if info.suspend_count else "")
            )
        except JDWPError as e:
            lines.append(f"  {tid:#018x}  <error: {e}>")
    return "\n".join(lines)


@mcp.tool()
def suspend_thread(thread_id: str) -> str:
    """Suspend a specific thread. thread_id is hex (e.g. '0x1' or '1')."""
    c = _get()
    tid = _parse_id(thread_id)
    c.suspend_thread(tid)
    return f"Thread {tid:#x} suspended."


@mcp.tool()
def resume_thread(thread_id: str) -> str:
    """Resume a specific thread. thread_id is hex (e.g. '0x1' or '1')."""
    c = _get()
    tid = _parse_id(thread_id)
    c.resume_thread(tid)
    return f"Thread {tid:#x} resumed."


@mcp.tool()
def thread_frames(thread_id: str, max_frames: int = 30) -> str:
    """Get the stack trace for a thread. Thread must be suspended.

    thread_id is hex. Returns frame IDs needed for get_local_variables.
    """
    c = _get()
    tid = _parse_id(thread_id)
    try:
        frames = c.thread_frames(tid, 0, max_frames)
    except JDWPError as e:
        return f"Error: {e}  (is the thread suspended?)"

    if not frames:
        return "No frames (thread may not be suspended or is a native thread)."

    lines = [f"Stack trace for thread {tid:#x} ({len(frames)} frames):"]
    for i, frame in enumerate(frames):
        frame = c.resolve_frame(frame)
        class_name = c.sig_to_display(frame.class_signature)
        lines.append(
            f"  #{i:<3} {class_name}.{frame.method_name}"
            f"\n       frame_id={frame.frame_id:#x}  code_index={frame.code_index}"
        )
    return "\n".join(lines)


# ── Class/type inspection ─────────────────────────────────────────────────────

@mcp.tool()
def list_classes(pattern: str = "") -> str:
    """List loaded classes. Optional pattern filters by name (substring, case-insensitive).

    Returns up to 200 matches. Use a more specific pattern to narrow results.
    """
    c = _get()
    classes = c.all_classes()
    if pattern:
        lp = pattern.lower()
        classes = [cl for cl in classes if lp in cl.signature.lower()]

    tag_names = {1: "class", 2: "interface", 3: "array"}
    lines = []
    for cl in classes[:200]:
        kind = tag_names.get(cl.ref_type_tag, "?")
        name = c.sig_to_display(cl.signature)
        lines.append(f"  {cl.ref_type_id:#018x}  [{kind:<9}] {name}")

    total, shown = len(classes), min(len(classes), 200)
    header = f"Classes ({shown} of {total} shown — narrow with pattern):\n" if total > 200 else f"Classes ({total}):\n"
    return header + "\n".join(lines)


@mcp.tool()
def get_class_members(class_id: str) -> str:
    """Get the fields and methods declared on a class. class_id is hex."""
    c = _get()
    cid = _parse_id(class_id)

    try:
        class_name = c.sig_to_display(c.signature(cid))
    except JDWPError:
        class_name = f"<ref:{cid:#x}>"

    lines = [f"Class: {class_name}", ""]

    try:
        flds = c.fields(cid)
        lines.append(f"Fields ({len(flds)}):")
        for f in flds:
            access = _mod_to_str(f.mod_bits)
            lines.append(f"  {f.field_id:#x}  {access}{c.sig_to_display(f.signature)} {f.name}")
    except JDWPError as e:
        lines.append(f"  <error: {e}>")

    lines.append("")

    try:
        meths = c.methods(cid)
        lines.append(f"Methods ({len(meths)}):")
        for m in meths:
            access = _mod_to_str(m.mod_bits)
            lines.append(f"  {m.method_id:#x}  {access}{m.name}{m.signature}")
    except JDWPError as e:
        lines.append(f"  <error: {e}>")

    return "\n".join(lines)


@mcp.tool()
def get_static_fields(class_id: str) -> str:
    """Read the current values of all static fields on a class. class_id is hex."""
    c = _get()
    cid = _parse_id(class_id)

    try:
        class_name = c.sig_to_display(c.signature(cid))
        flds = c.fields(cid)
    except JDWPError as e:
        return f"Error: {e}"

    static_fields = [f for f in flds if f.mod_bits & 0x8]
    if not static_fields:
        return f"{class_name}: no static fields."

    try:
        values = c.get_static_values(cid, [f.field_id for f in static_fields])
    except JDWPError as e:
        return f"Error reading values: {e}"

    lines = [f"Static fields of {class_name}:"]
    for fi, (tag, val) in zip(static_fields, values):
        lines.append(f"  {c.sig_to_display(fi.signature)} {fi.name} = {c.value_to_display(tag, val)}")
    return "\n".join(lines)


# ── Object inspection ─────────────────────────────────────────────────────────

@mcp.tool()
def get_object_fields(object_id: str) -> str:
    """Read all instance field values of an object. object_id is hex."""
    c = _get()
    oid = _parse_id(object_id)

    try:
        _, ref_type_id = c.object_reference_type(oid)
        class_name = c.sig_to_display(c.signature(ref_type_id))
        flds = c.fields(ref_type_id)
    except JDWPError as e:
        return f"Error: {e}"

    instance_fields = [f for f in flds if not (f.mod_bits & 0x8)]
    if not instance_fields:
        return f"<{class_name}@{oid:#x}>: no instance fields."

    try:
        values = c.object_get_values(oid, [f.field_id for f in instance_fields])
    except JDWPError as e:
        return f"Error reading values: {e}"

    lines = [f"<{class_name}@{oid:#x}>:"]
    for fi, (tag, val) in zip(instance_fields, values):
        lines.append(f"  {c.sig_to_display(fi.signature)} {fi.name} = {c.value_to_display(tag, val)}")
    return "\n".join(lines)


@mcp.tool()
def get_string_value(object_id: str) -> str:
    """Get the text of a java.lang.String object. object_id is hex."""
    c = _get()
    oid = _parse_id(object_id)
    try:
        return f'"{c.string_value(oid)}"'
    except JDWPError as e:
        return f"Error: {e}"


# ── Frame / local variable inspection ────────────────────────────────────────

@mcp.tool()
def get_local_variables(thread_id: str, frame_index: int = 0) -> str:
    """Read local variables from a stack frame. Thread must be suspended.

    thread_id is hex. frame_index is 0-based (use thread_frames to see frame list).
    Requires the class was compiled with debug info (-g).
    """
    c = _get()
    tid = _parse_id(thread_id)

    try:
        frames = c.thread_frames(tid, frame_index, 1)
    except JDWPError as e:
        return f"Error getting frames: {e}  (is the thread suspended?)"

    if not frames:
        return f"No frame at index {frame_index}."

    frame = c.resolve_frame(frames[0])
    class_name = c.sig_to_display(frame.class_signature)

    try:
        variables = c.variable_table(frame.class_id, frame.method_id)
    except JDWPError as e:
        return f"Cannot read variable table: {e}  (compiled without -g?)"

    if not variables:
        return f"Frame #{frame_index} ({class_name}.{frame.method_name}): no debug variable info."

    lines = [f"Locals in frame #{frame_index} ({class_name}.{frame.method_name}):"]
    for var in variables:
        tag = _sig_to_tag(var.signature)
        try:
            [(vtag, val)] = c.frame_get_values(tid, frame.frame_id, [(var.slot, tag)])
            display = c.value_to_display(vtag, val)
        except JDWPError as e:
            display = f"<error: {e}>"
        lines.append(
            f"  {c.sig_to_display(var.signature)} {var.name} = {display}  (slot {var.slot})"
        )
    return "\n".join(lines)


@mcp.tool()
def get_this_object(thread_id: str, frame_index: int = 0) -> str:
    """Get the 'this' reference for a stack frame. Thread must be suspended."""
    c = _get()
    tid = _parse_id(thread_id)

    try:
        frames = c.thread_frames(tid, frame_index, 1)
    except JDWPError as e:
        return f"Error: {e}"

    if not frames:
        return f"No frame at index {frame_index}."

    frame = frames[0]
    try:
        tag, val = c.frame_this_object(tid, frame.frame_id)
        return f"this = {c.value_to_display(tag, val)}"
    except JDWPError as e:
        return f"Error: {e}  (static method?)"


# ── Breakpoints ───────────────────────────────────────────────────────────────

@mcp.tool()
def set_breakpoint(class_signature: str, method_name: str, line_number: int) -> str:
    """Set a breakpoint at a specific line in a method.

    class_signature: JVM descriptor, e.g. 'Lcom/example/MyClass;'
    method_name: just the method name, e.g. 'processOrder'
    line_number: source line number

    Returns the request_id needed to clear the breakpoint later.
    When hit, the JVM sends a BREAKPOINT event and suspends all threads.
    """
    c = _get()
    classes = c.classes_by_signature(class_signature)
    if not classes:
        return f"Class not found: {class_signature}"

    cl = classes[0]
    meths = c.methods(cl.ref_type_id)
    method = next((m for m in meths if m.name == method_name), None)
    if not method:
        available = ", ".join(m.name for m in meths if not m.name.startswith("<"))
        return f"Method '{method_name}' not found. Available: {available}"

    try:
        line_table = c.line_table(cl.ref_type_id, method.method_id)
    except JDWPError as e:
        return f"Cannot get line table: {e}  (compiled without debug info?)"

    if not line_table:
        return "No line table available (compiled without -g?)."

    # Find the first entry at or after the requested line
    entry = next(
        ((idx, ln) for idx, ln in sorted(line_table, key=lambda x: x[1]) if ln >= line_number),
        line_table[-1],
    )
    code_index, actual_line = entry

    req_id = c.set_breakpoint(cl.ref_type_id, method.method_id, code_index, cl.ref_type_tag)
    return (
        f"Breakpoint set: {c.sig_to_display(class_signature)} {method_name}:{actual_line}  "
        f"(code_index={code_index:#x}, request_id={req_id})"
    )


@mcp.tool()
def clear_breakpoint(request_id: int) -> str:
    """Clear a breakpoint by its request_id (from set_breakpoint)."""
    _get().clear_event_request(EventKind.BREAKPOINT, request_id)
    return f"Breakpoint request {request_id} cleared."


# ── Utilities ─────────────────────────────────────────────────────────────────

def _parse_id(s: str) -> int:
    s = s.strip()
    return int(s, 16) if s.startswith(("0x", "0X")) else int(s)


def _sig_to_tag(sig: str) -> int:
    mapping = {
        "B": Tag.BYTE, "C": Tag.CHAR, "D": Tag.DOUBLE, "F": Tag.FLOAT,
        "I": Tag.INT, "J": Tag.LONG, "S": Tag.SHORT, "Z": Tag.BOOLEAN, "V": Tag.VOID,
    }
    if sig in mapping:
        return mapping[sig]
    return Tag.OBJECT


def _mod_to_str(mod_bits: int) -> str:
    parts = []
    if mod_bits & 0x0001:
        parts.append("public")
    if mod_bits & 0x0002:
        parts.append("private")
    if mod_bits & 0x0004:
        parts.append("protected")
    if mod_bits & 0x0008:
        parts.append("static")
    if mod_bits & 0x0010:
        parts.append("final")
    if mod_bits & 0x0400:
        parts.append("abstract")
    return (" ".join(parts) + " ") if parts else ""
