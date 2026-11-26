from xml.dom.minidom import parseString

from dicttoxml import dicttoxml
from jinja2 import Environment
from pydantic import BaseModel

from san2patch.patching.context.cwe_policy import (
    cwe_family,
    normalize_cwe,
    resolve_family,
)

INDENT = "    "


def trace_to_str(trace):
    return f"{trace.file_name}@{trace.start_line}@{trace.function_name}"


def loc_to_str(loc):
    return f"{loc.file_name}:{loc.start_line}:{loc.end_line}"


def convert_to_xml(value, key: str):
    """Convert a dictionary or list to XML string."""
    if value is None or value == "":
        return ""

    if isinstance(value, BaseModel):
        value = value.model_dump()

    if isinstance(value, dict):
        # check if the dict is empty like dummy vuln info state
        for _, v in value.items():
            if v != "" or v is not None:
                break
        else:
            return ""

    xml_bytes = dicttoxml(value, custom_root=key, attr_type=False)

    # Pretty print the XML
    dom = parseString(xml_bytes)
    pretty = dom.toprettyxml(indent=INDENT)
    return "\n".join(pretty.split("\n")[1:])


def adjust_indent(xml_string: str, base_indent):
    """
    Adjust the indent of XML content to match the Jinja2 template's current indentation.
    """
    lines = xml_string.splitlines()
    adjusted_lines = [
        (base_indent * INDENT + line) if line.strip() else line for line in lines
    ]
    return "\n".join(adjusted_lines)


def _field(obj, name, default=None):
    """Read a field from either a pydantic model or its ``model_dump()`` dict.

    Prompts are invoked both ways: ``ask(llm, Prompt, state)`` keeps nested
    pydantic objects (``BaseLLMPatcher.invoke`` only does a shallow
    ``__dict__``), while ``ask(llm, Prompt, {**state.model_dump(), ...})``
    passes plain dicts. Templates must work with both.
    """
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(name, default)
    try:
        return getattr(obj, name, default)
    except Exception:
        # jinja2's Undefined raises UndefinedError (not AttributeError) on
        # attribute access, so getattr's default does not cover it.
        return default


def san_facts_block(facts) -> str:
    """Render structured sanitizer facts as a prompt block.

    Returns an empty string when nothing could be extracted, so that a template
    using this filter degrades to the baseline prompt rather than emitting an
    empty, confusing section.
    """
    # Falsy covers None, {} and jinja2's Undefined, which is what the
    # `no_comprehend` ablation passes: its state has no sanitizer_facts field.
    # A real SanitizerFacts model is always truthy, including an empty one.
    if not facts:
        return ""

    error_class = _field(facts, "error_class", "") or ""
    ubsan_message = _field(facts, "ubsan_message", "") or ""
    if not error_class and not ubsan_message:
        return ""

    lines = [
        "<Sanitizer_Facts>",
        INDENT + "<Note>These values were extracted from the sanitizer report by a "
        "deterministic parser. They are measured, not inferred: treat them as "
        "ground truth and prefer them over any conflicting guess.</Note>",
    ]

    def add(tag: str, value):
        if value in (None, "", 0, False):
            return
        lines.append(f"{INDENT}<{tag}>{value}</{tag}>")

    add("Sanitizer", _field(facts, "sanitizer", ""))
    add("Error_Class", error_class)

    access_type = _field(facts, "access_type", "") or ""
    access_size = _field(facts, "access_size", 0) or 0
    if access_type or access_size:
        add("Access", f"{access_type} of {access_size} bytes".strip())

    region_size = _field(facts, "region_size", 0) or 0
    region_kind = _field(facts, "region_kind", "") or ""
    region_relation = _field(facts, "region_relation", "") or ""
    region_offset = _field(facts, "region_offset", 0) or 0
    if region_size or region_kind:
        desc = f"{region_size}-byte {region_kind} region".strip()
        phrasing = {
            "right": "past the end of",
            "left": "before the start of",
            "inside": "inside",
        }.get(region_relation)
        if phrasing:
            desc += f"; the access begins {region_offset} bytes {phrasing} it"
        add("Region", desc)

    add("Global_Variable", _field(facts, "global_name", ""))
    add("Faulting_Address", _field(facts, "fault_address", ""))
    if _field(facts, "is_null_deref", False):
        add("Null_Dereference", "yes")
        add("Null_Field_Offset", _field(facts, "null_field_offset", 0))
    if _field(facts, "has_free_trace", False):
        add("Has_Free_Trace", "yes")
    add("UBSan_Location", _field(facts, "ubsan_location", ""))
    add("UBSan_Message", ubsan_message)
    add("Crash_Frame_Count", _field(facts, "crash_frame_count", 0))
    add("Innermost_Project_Frame", _field(facts, "innermost_frame", ""))

    derived = _field(facts, "derived", []) or []
    if derived:
        lines.append(INDENT + "<Derived_Constraints>")
        for item in derived:
            lines.append(f"{INDENT * 2}<Constraint>{item}</Constraint>")
        lines.append(INDENT + "</Derived_Constraints>")

    lines.append("</Sanitizer_Facts>")
    return "\n".join(lines)


jinja_env = Environment(autoescape=False)

jinja_env.filters["to_xml"] = convert_to_xml
jinja_env.filters["adjust_indent"] = adjust_indent
jinja_env.filters["trace_to_str"] = trace_to_str
jinja_env.filters["loc_to_str"] = loc_to_str
jinja_env.filters["san_facts_block"] = san_facts_block
jinja_env.filters["cwe_id"] = normalize_cwe
jinja_env.filters["cwe_family"] = cwe_family
jinja_env.globals["resolve_cwe_family"] = resolve_family
