"""Deterministic extraction of structured facts from sanitizer output.

San2Patch already parses the sanitizer log into stack traces via an LLM call
(``comprehend/get_stack_trace.jinja2``).  That parse is accurate, but it keeps
*only* the frames: every quantitative fact in the report -- the access size, the
size of the region that was overrun, which side of the region was touched,
whether the faulting address is NULL -- is dropped before the pipeline reaches
``wheretofix``, the judge, or ``genpatch``.

Those numbers are exactly what discriminates between candidate fix locations.
For CVE-2016-1839 the report says ``READ of size 73661`` against a
``65552-byte region``: the requested length is larger than the whole
allocation, which rules out a bounds check inside ``dict.c`` (the innermost
frame) and points at whichever frame computed the length.  The baseline judge
never sees either number, so it scores locations purely on "is this the file
the crash was reported in", which is circular with ``comprehend``.

This module parses those fields with regexes (no LLM, no cost, no variance)
and, more importantly, turns them into *derived constraints*: short natural
language statements about where the fix can and cannot be, which downstream
prompts can be scored against.
"""

from __future__ import annotations

import re

from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# Regexes
# ---------------------------------------------------------------------------

_RE_ASAN_HEADER = re.compile(
    r"ERROR:\s+(?P<sanitizer>\w*Sanitizer):\s+(?P<error_class>[\w-]+)"
)
_RE_ASAN_ADDRESS = re.compile(
    r"ERROR:\s+\w*Sanitizer:\s+[\w-]+\s+on\s+(?:unknown\s+)?address\s+(?P<addr>0x[0-9a-f]+)"
)
_RE_UBSAN = re.compile(
    r"^(?P<loc>[^\s:]+:\d+:\d+):\s+runtime error:\s+(?P<msg>.+)$", re.MULTILINE
)
_RE_ACCESS = re.compile(
    r"^(?P<kind>READ|WRITE)\s+of\s+size\s+(?P<size>\d+)", re.MULTILINE
)
_RE_NEGATIVE_SIZE = re.compile(r"negative-size-param:\s*\(size=(?P<size>-?\d+)\)")

# "0x... is located 0 bytes to the right of 65552-byte region [0x..,0x..)"
# "0x... is located 2051 bytes inside of 69633-byte region [0x..,0x..)"
_RE_HEAP_REGION = re.compile(
    r"is located\s+(?P<offset>\d+)\s+bytes\s+(?P<rel>to the right of|to the left of|inside of)\s+"
    r"(?P<size>\d+)-byte region"
)
# "0x... is located 62 bytes to the left of global variable 'foo' defined in
#  'bar.c:1849:21' (0x..) of size 4098"
_RE_GLOBAL_REGION = re.compile(
    r"is located\s+(?P<offset>\d+)\s+bytes\s+(?P<rel>to the right of|to the left of|inside of)\s+"
    r"global variable '(?P<name>[^']+)'(?:\s+defined in '(?P<defined_in>[^']+)')?"
    r".*?of size\s+(?P<size>\d+)"
)
# "Address 0x... is located in stack of thread T0 at offset 96 in frame"
_RE_STACK_REGION = re.compile(
    r"is located in stack of thread\s+\S+\s+at offset\s+(?P<offset>\d+)"
)

_RE_FREED_BY = re.compile(r"^freed by thread .* here:", re.MULTILINE)
_RE_ALLOCATED_BY = re.compile(
    r"^(?:previously )?allocated by thread .* here:", re.MULTILINE
)

# "    #1 0x55.. in xmlDictAddString /path/to/src/dict.c:285"
_RE_FRAME = re.compile(
    r"^\s*#(?P<idx>\d+)\s+0x[0-9a-f]+\s+(?:in\s+(?P<func>\S+)\s+)?(?P<rest>.*)$",
    re.MULTILINE,
)
_RE_FRAME_SRC = re.compile(r"^(?P<file>[^\s()]+):(?P<line>\d+)(?::\d+)?$")

# Addresses at or below this are treated as a NULL base pointer plus a small
# struct-field offset rather than a wild pointer.
_NULL_PAGE = 0x1000


# ---------------------------------------------------------------------------
# Model
# ---------------------------------------------------------------------------


class SanitizerFacts(BaseModel):
    """Structured, machine-extracted facts about a single sanitizer report."""

    sanitizer: str = Field(default="", description="e.g. AddressSanitizer")
    error_class: str = Field(
        default="", description="e.g. heap-buffer-overflow, SEGV, FPE"
    )

    # Memory access
    access_type: str = Field(default="", description="READ or WRITE")
    access_size: int = Field(default=0, description="bytes touched by the bad access")

    # Region that was overrun
    region_kind: str = Field(default="", description="heap, stack, global or empty")
    region_size: int = Field(default=0, description="size of the region in bytes")
    region_offset: int = Field(
        default=0, description="distance from the region boundary"
    )
    region_relation: str = Field(
        default="", description="left, right or inside the region"
    )
    global_name: str = Field(default="", description="name of the global, if any")
    global_defined_in: str = Field(
        default="", description="where the global is defined"
    )

    # Fault address
    fault_address: str = Field(default="")
    is_null_deref: bool = Field(default=False)
    null_field_offset: int = Field(
        default=0, description="offset from NULL, i.e. the struct field offset"
    )

    # Lifetime traces
    has_free_trace: bool = Field(default=False)
    has_alloc_trace: bool = Field(default=False)

    # UBSan
    ubsan_message: str = Field(default="")
    ubsan_location: str = Field(default="")

    # Frames
    crash_frame_count: int = Field(default=0)
    innermost_frame: str = Field(
        default="",
        description="file:line of the first project frame in the crash trace",
    )

    derived: list[str] = Field(
        default_factory=list,
        description="Constraints derived from the numbers above, in plain language.",
    )

    def is_empty(self) -> bool:
        return not self.error_class and not self.ubsan_message


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


def _relative_src_path(path: str) -> str:
    """Strip the benchmark container prefix so paths match the rest of the pipeline.

    Frames are logged as absolute container paths
    (``/experiment/san2patch-benchmark/libxml2/CVE-2016-1839/src/dict.c``) but
    every prompt in San2Patch asks for paths relative to the source root, and
    ``San2PatchContextManager.find_file`` resolves them that way.  Keep the part
    after the last ``/src/`` so the two agree.
    """
    marker = "/src/"
    idx = path.rfind(marker)
    if idx != -1:
        return path[idx + len(marker) :]
    return path


def _parse_frames(san_output: str) -> tuple[int, str]:
    """Return (frame count of the first trace, first project ``file:line``).

    "Project" means the frame carries a source path, as opposed to a bare
    library offset like ``(/usr/lib/.../libasan.so.4+0x79732)``.  The first
    such frame is the innermost line of our own code, which is where the
    baseline pipeline anchors by default.
    """
    count = 0
    innermost = ""
    seen_any = False

    for match in _RE_FRAME.finditer(san_output):
        idx = int(match.group("idx"))
        if seen_any and idx == 0:
            # Start of a second trace ("allocated by" / "freed by") -- stop.
            break
        seen_any = True
        count += 1

        if innermost:
            continue
        rest = match.group("rest").strip()
        src = _RE_FRAME_SRC.match(rest)
        if src:
            innermost = f"{_relative_src_path(src.group('file'))}:{src.group('line')}"

    return count, innermost


def _parse_region(facts: SanitizerFacts, san_output: str) -> None:
    global_match = _RE_GLOBAL_REGION.search(san_output)
    if global_match:
        facts.region_kind = "global"
        facts.region_offset = int(global_match.group("offset"))
        facts.region_relation = (
            global_match.group("rel").replace("to the ", "").replace(" of", "")
        )
        facts.region_size = int(global_match.group("size"))
        facts.global_name = global_match.group("name") or ""
        facts.global_defined_in = global_match.group("defined_in") or ""
        return

    heap_match = _RE_HEAP_REGION.search(san_output)
    if heap_match:
        facts.region_kind = "heap"
        facts.region_offset = int(heap_match.group("offset"))
        facts.region_relation = (
            heap_match.group("rel").replace("to the ", "").replace(" of", "")
        )
        facts.region_size = int(heap_match.group("size"))
        return

    stack_match = _RE_STACK_REGION.search(san_output)
    if stack_match:
        facts.region_kind = "stack"
        facts.region_offset = int(stack_match.group("offset"))


def parse_sanitizer_facts(san_output: str) -> SanitizerFacts:
    """Parse a sanitizer report into structured facts plus derived constraints."""
    facts = SanitizerFacts()

    if not san_output:
        return facts

    header = _RE_ASAN_HEADER.search(san_output)
    if header:
        facts.sanitizer = header.group("sanitizer")
        facts.error_class = header.group("error_class")

    ubsan = _RE_UBSAN.search(san_output)
    if ubsan:
        facts.ubsan_location = ubsan.group("loc")
        facts.ubsan_message = ubsan.group("msg").strip()
        if not facts.sanitizer:
            facts.sanitizer = "UndefinedBehaviorSanitizer"
        if not facts.error_class:
            facts.error_class = _classify_ubsan(facts.ubsan_message)

    address = _RE_ASAN_ADDRESS.search(san_output)
    if address:
        facts.fault_address = address.group("addr")
        try:
            addr_int = int(facts.fault_address, 16)
        except ValueError:
            addr_int = -1
        if 0 <= addr_int < _NULL_PAGE:
            facts.is_null_deref = True
            facts.null_field_offset = addr_int

    access = _RE_ACCESS.search(san_output)
    if access:
        facts.access_type = access.group("kind")
        facts.access_size = int(access.group("size"))
    else:
        negative = _RE_NEGATIVE_SIZE.search(san_output)
        if negative:
            facts.access_size = int(negative.group("size"))

    _parse_region(facts, san_output)

    facts.has_free_trace = bool(_RE_FREED_BY.search(san_output))
    facts.has_alloc_trace = bool(_RE_ALLOCATED_BY.search(san_output))

    facts.crash_frame_count, facts.innermost_frame = _parse_frames(san_output)

    facts.derived = derive_constraints(facts)

    return facts


def _classify_ubsan(message: str) -> str:
    lowered = message.lower()
    if "signed integer overflow" in lowered or "cannot be represented" in lowered:
        return "integer-overflow"
    if "shift" in lowered:
        return "invalid-shift"
    if "division by zero" in lowered or "divide by zero" in lowered:
        return "divide-by-zero"
    if "outside the range of representable values" in lowered:
        return "bad-conversion"
    if "null pointer" in lowered:
        return "null-dereference"
    return "undefined-behavior"


# ---------------------------------------------------------------------------
# Derived constraints
# ---------------------------------------------------------------------------


def derive_constraints(facts: SanitizerFacts) -> list[str]:
    """Turn the raw numbers into statements about where the fix can live.

    Each string is written to be directly checkable against a proposed fix
    location, so that the judge has something to score other than "does this
    file match the one named in the crash report".
    """
    out: list[str] = []

    size = facts.access_size
    region = facts.region_size

    # --- Buffer overflows -------------------------------------------------
    if size and region and size > region:
        out.append(
            f"The access touches {size} bytes but the entire region is only "
            f"{region} bytes. The requested length is LARGER THAN THE WHOLE "
            f"ALLOCATION, so this is not an off-by-one at the access site: the "
            f"length or the base pointer was computed incorrectly in an earlier "
            f"(higher-numbered) frame. A bounds check added inside the innermost "
            f"copy/lookup frame would have to reject this call outright and would "
            f"not restore correct behaviour. PREFER the frame that computes the "
            f"length or the pointer over the frame that performs the access."
        )
    elif size and region and facts.region_relation == "right":
        overrun = facts.region_offset + size - region
        if facts.region_offset == 0:
            out.append(
                f"The access starts exactly at the end of a {region}-byte region "
                f"and reads/writes {size} bytes. The index or cursor reached the "
                f"boundary and was not re-checked before use; the fix belongs at "
                f"the point where the index is advanced or tested."
            )
        else:
            out.append(
                f"The access starts {facts.region_offset} bytes past the end of a "
                f"{region}-byte region, overrunning it by {max(overrun, 0)} bytes. "
                f"This is an off-the-end access: an upper-bound check against the "
                f"region's real size at or just before the access site is the "
                f"expected fix."
            )

    if facts.region_relation == "left" and region:
        out.append(
            f"The access begins {facts.region_offset} bytes BEFORE the start of a "
            f"{region}-byte region (buffer UNDERFLOW, not overflow). Something "
            f"decremented a pointer or produced a negative index. Look for pointer "
            f"subtraction (`p - n`) or a signed index, and check the LOWER bound. "
            f"Adding an upper-bound/maximum-length check will NOT fix this."
        )

    if facts.region_relation == "inside" and size and region:
        overrun = facts.region_offset + size - region
        if overrun > 0:
            out.append(
                f"The access starts {facts.region_offset} bytes into a {region}-byte "
                f"region and touches {size} bytes, running {overrun} bytes past the "
                f"end. The start offset is valid; it is the length that is wrong."
            )

    if facts.region_kind == "global" and facts.global_name:
        where = (
            f" defined in {facts.global_defined_in}" if facts.global_defined_in else ""
        )
        out.append(
            f"The region is the GLOBAL variable '{facts.global_name}'{where}, of "
            f"size {facts.region_size} bytes. Its size is fixed at compile time, so "
            f"the fix is to bound the index against that constant, not to allocate "
            f"more memory."
        )

    if facts.region_kind == "stack":
        out.append(
            "The region is a STACK buffer in the crashing frame. Its size is fixed "
            "at compile time, so the fix is to bound the write against that size "
            "(or to use a size-limited copy), not to reallocate."
        )

    # --- NULL dereference -------------------------------------------------
    if facts.is_null_deref:
        if facts.null_field_offset == 0:
            detail = "a NULL pointer was dereferenced directly"
        else:
            detail = (
                f"a NULL base pointer was dereferenced at field offset "
                f"{facts.null_field_offset} (0x{facts.null_field_offset:x}), i.e. the "
                f"code evaluated something like `p->field` where `p` is NULL"
            )
        out.append(
            f"The faulting address is {facts.fault_address}: {detail}. EXACTLY ONE "
            f"pointer expression on the crashing line is NULL. Identify which one, "
            f"and guard or populate THAT pointer. Adding a NULL check on a different "
            f"pointer in the same function will leave the crash in place."
        )
        out.append(
            "Decide between the two real options: (a) the pointer is legitimately "
            "optional, so the crashing code must tolerate NULL; or (b) an earlier "
            "step should have set it, so the fix belongs there. Do not disable or "
            "skip the surrounding feature to make the crash disappear."
        )

    if facts.error_class == "SEGV" and not facts.is_null_deref and facts.fault_address:
        out.append(
            f"The faulting address is {facts.fault_address}, which is NOT NULL and "
            f"not a small offset from NULL: a pointer holds a WILD or stale value "
            f"rather than being unset. A NULL check will not catch this. Find where "
            f"the pointer is computed or advanced and bound it there."
        )

    # --- Divide by zero ---------------------------------------------------
    if facts.error_class == "FPE" or facts.error_class == "divide-by-zero":
        out.append(
            "A divisor (or modulus) is zero at the crash line. Validating the "
            "divisor immediately before the operation stops the crash; rejecting "
            "the zero where it is first read from input is usually what upstream "
            "did. Either is acceptable, but the check must be on the divisor "
            "itself, not on an unrelated field."
        )

    # --- Use after free ---------------------------------------------------
    if facts.has_free_trace:
        out.append(
            "The report contains BOTH a free trace and a use trace, so this is a "
            "lifetime bug. The free site and the access site are both legitimate "
            "fix locations and a correct patch usually changes the lifetime "
            "(clear the pointer at free, or do not free yet) rather than only "
            "adding a check at the access."
        )

    # --- Negative size ----------------------------------------------------
    if facts.access_size < 0:
        out.append(
            f"The size argument is NEGATIVE ({facts.access_size}). A signed value "
            f"was computed as a difference and then passed to a function taking an "
            f"unsigned size. The fix is to validate the subtraction that produced "
            f"it, in the frame that computes it."
        )

    # --- UBSan ------------------------------------------------------------
    if facts.ubsan_message:
        out.append(
            f"UndefinedBehaviorSanitizer reported at {facts.ubsan_location}: "
            f'"{facts.ubsan_message}". There is no memory corruption here. The fix '
            f"is a range or overflow check on the operands of that exact "
            f"expression, at that exact line; moving the fix elsewhere is almost "
            f"certainly wrong."
        )

    # --- Frame guidance ---------------------------------------------------
    if facts.innermost_frame and facts.crash_frame_count:
        out.append(
            f"The crash trace has {facts.crash_frame_count} frames and the innermost "
            f"frame in project source is {facts.innermost_frame}. Note that the "
            f"innermost frame is where the fault was DETECTED, which is not "
            f"necessarily where the bad value was PRODUCED."
        )
    elif facts.crash_frame_count:
        out.append(
            f"The crash trace has {facts.crash_frame_count} frames but NONE of them "
            f"carry a source file and line: the binary is unsymbolized. The fix "
            f"location cannot be read off the report and must be established from "
            f"the source. Treat any proposed location as low-confidence."
        )

    return out
