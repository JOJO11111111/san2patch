"""CWE normalisation and symptom-aware fault-localisation policy.

Why this module exists
----------------------
``wheretofix/select_location.jinja2`` branched on the vulnerability type with
exact string equality::

    {% if "CWE-416" == vuln_info_final.type %}
    {% elif "CWE-122" == vuln_info_final.type %}
    {% elif "CWE-119" == vuln_info_final.type %}
    {% else %}

But ``comprehend/vuln_type.jinja2`` asks the model for the CWE *"ID and Name"*
and explicitly tells it to prefer specific CWEs *"such as CWE-125 ... instead of
CWE-119"*.  The value that reaches the template is therefore always something
like ``"CWE-125: Out-of-bounds Read"``, never a bare ``"CWE-416"``.  None of the
three branches can ever match, and nothing normalises the string in between.

Consequence: in every run, the CWE-specialised guidance -- including the
use-after-free rule that a free frame and a crash frame must be selected
together -- silently falls through to the generic ``else`` branch.  Confirmed
against all stored ``*_graph_output.json`` runs, where ``vuln_info_final.type``
is ``CWE-476: NULL Pointer Dereference``, ``CWE-369: Divide By Zero`` and
``CWE-125: Out-of-bounds Read``.

``normalize_cwe`` and ``cwe_family`` below make the branch fire, and
``family_is`` lets templates match on a family rather than on one exact ID, so
the mapping does not break again the next time the model answers ``CWE-787``
instead of ``CWE-119``.
"""

from __future__ import annotations

import re

_RE_CWE = re.compile(r"CWE[-_\s]?(\d+)", re.IGNORECASE)

# Families group CWEs that call for the same fault-localisation strategy.
# Keyed by family -> the CWE numbers that belong to it.
_FAMILY_MEMBERS: dict[str, set[int]] = {
    # Lifetime bugs: the free site and the use site are both candidates.
    "use_after_free": {415, 416, 672, 763, 825},
    # Heap overflow specifically: the allocation site is also a candidate,
    # because under-allocating is as plausible as over-reading.
    "heap_overflow": {122, 761},
    # Other spatial memory errors: fix at the access.
    "buffer_overflow": {
        118,
        119,
        120,
        121,
        123,
        124,
        125,
        126,
        127,
        170,
        193,
        786,
        787,
        788,
        805,
        806,
        823,
    },
    # The pointer is unset.
    "null_deref": {476, 690, 824},
    "divide_by_zero": {369},
    "integer": {128, 190, 191, 192, 194, 195, 196, 197, 680, 681},
    "uninitialized": {457, 908, 909},
    "resource": {401, 404, 770, 771, 772, 775},
    "infinite_loop": {834, 835},
    "missing_check": {20, 252, 253, 754, 755},
}

_CWE_TO_FAMILY: dict[int, str] = {
    number: family for family, members in _FAMILY_MEMBERS.items() for number in members
}


def normalize_cwe(value: object) -> str:
    """Return the bare ``CWE-<n>`` id from any free-text CWE reference.

    ``"CWE-125: Out-of-bounds Read"`` -> ``"CWE-125"``.
    Returns ``""`` when no CWE id is present.
    """
    if not value:
        return ""
    match = _RE_CWE.search(str(value))
    if not match:
        return ""
    return f"CWE-{int(match.group(1))}"


def cwe_number(value: object) -> int:
    """Return the CWE number, or ``0`` when there is none."""
    normalized = normalize_cwe(value)
    if not normalized:
        return 0
    return int(normalized.split("-")[1])


def cwe_family(value: object) -> str:
    """Map a free-text CWE reference onto a fault-localisation family.

    Returns ``"other"`` for a recognised CWE outside the table and ``""`` when
    no CWE could be read at all, so templates can tell "unknown CWE" apart from
    "no CWE".
    """
    number = cwe_number(value)
    if not number:
        return ""
    return _CWE_TO_FAMILY.get(number, "other")


def resolve_family(vuln_type: object, root_cause: object = None) -> str:
    """Pick a family from the vulnerability type, falling back to the root cause.

    ``comprehend`` produces both: ``type`` is instructed to be specific
    (``CWE-125``) while ``root_cause`` is drawn from a fixed, more abstract list
    (``CWE-119``).  The specific one is the better signal, but it is also the
    one the model is most likely to answer with an unlisted CWE, so fall back
    rather than dropping to the generic branch.
    """
    family = cwe_family(vuln_type)
    if family and family != "other":
        return family

    fallback = cwe_family(root_cause)
    if fallback and fallback != "other":
        return fallback

    return family or fallback
