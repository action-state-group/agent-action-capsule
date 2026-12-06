# SPDX-License-Identifier: BSD-3-Clause
"""Build a Disclosure Envelope from a plain disclosure policy file.

The policy file says which recipient gets which Disclosure Envelope members.
It is non-normative tooling: it adds no member or vocabulary to the Disclosure
Envelope profile and only chooses among the profile's disclosure-eligible
members. A recipient id is a label the producer chooses, not an identity; the
file binds no id to a key or an organization.

``build_disclosure_envelope_from_policy`` selects exactly one recipient, holds
back every member the policy does not name for it (default deny), and builds
the envelope through :func:`build_disclosure_envelope`, so DE-1 through DE-3
still run. Any refusal raises :class:`ValueError` whose message starts with a
stable code and no envelope is produced.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from .canonical import loads_bounded
from .disclosure_envelope import INELIGIBLE, build_disclosure_envelope
from .registries import DISCLOSURE_ELIGIBLE_FIELDS

POLICY_FORMAT_VERSION = "1"

POLICY_MALFORMED = "policy_malformed"
POLICY_AMBIGUOUS = "policy_ambiguous"
POLICY_RECIPIENT_REQUIRED = "policy_recipient_required"
POLICY_UNKNOWN_RECIPIENT = "policy_unknown_recipient"
POLICY_MEMBER_NOT_IN_RECORD = "policy_member_not_in_record"

_SURROGATE = re.compile("[\ud800-\udfff]")


class _DuplicateMember(ValueError):
    pass


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _DuplicateMember(key)
        out[key] = value
    return out


def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _holds_surrogate(value: Any) -> bool:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if _SURROGATE.search(item):
                return True
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return False


def _malformed(detail: str) -> ValueError:
    return ValueError(f"{POLICY_MALFORMED}: {detail}")


def parse_disclosure_policy(policy_text: str) -> dict[str, list[str]]:
    """Validate a policy file's text; return its recipients' member lists.

    The text is one UTF-8 string. A byte order mark, a lone surrogate, a
    repeated object name, over-deep nesting, an unknown key, an unsupported
    ``format_version``, a repeated or non-eligible member name all refuse the
    whole policy, so a policy is never read partially.
    """
    if not isinstance(policy_text, str):
        raise _malformed("the policy is not text")
    try:
        parsed = loads_bounded(policy_text, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
    except _DuplicateMember as err:
        raise ValueError(f"{POLICY_AMBIGUOUS}: repeated object name {err.args[0]!r}") from err
    except (ValueError, TypeError, RecursionError) as err:
        raise _malformed(str(err)) from err
    if _holds_surrogate(parsed):
        raise _malformed("lone surrogate")
    if not isinstance(parsed, dict) or set(parsed) != {"format_version", "recipients"}:
        raise _malformed("the policy must be an object with exactly format_version and recipients")
    if parsed["format_version"] != POLICY_FORMAT_VERSION:
        raise _malformed("unsupported format_version")
    recipients = parsed["recipients"]
    if not isinstance(recipients, dict) or not recipients:
        raise _malformed("recipients must be a non-empty object")
    result: dict[str, list[str]] = {}
    for recipient, entry in recipients.items():
        if recipient == "":
            raise _malformed("a recipient id must not be empty")
        if not isinstance(entry, dict) or set(entry) != {"disclose"}:
            raise _malformed(f"recipient {recipient!r} must be an object with exactly disclose")
        members = entry["disclose"]
        if not isinstance(members, list) or not all(isinstance(m, str) for m in members):
            raise _malformed(f"disclose for {recipient!r} must be a list of member names")
        if len(set(members)) != len(members):
            raise _malformed(f"disclose for {recipient!r} repeats a member")
        for member in members:
            if member not in DISCLOSURE_ELIGIBLE_FIELDS:
                raise ValueError(f"{INELIGIBLE}: {member}")
        result[recipient] = list(members)
    return result


def build_disclosure_envelope_from_policy(
    capsule: Mapping[str, Any],
    record: Mapping[str, Any],
    policy_text: str,
    recipient: str,
) -> dict[str, Any]:
    """Build the one envelope the policy allows ``recipient``.

    ``record`` maps a member name to the preimage the producer holds. Only the
    members the policy lists for ``recipient`` are copied from it. The call is
    refused, with no envelope, when the policy is malformed or ambiguous, the
    recipient is empty or not named exactly, or a listed member is missing from
    ``record`` (never a quiet drop: the recipient would get less than the
    policy promises).
    """
    policy = parse_disclosure_policy(policy_text)
    if not isinstance(recipient, str) or recipient == "":
        raise ValueError(f"{POLICY_RECIPIENT_REQUIRED}: name one recipient")
    if recipient not in policy:
        raise ValueError(f"{POLICY_UNKNOWN_RECIPIENT}: {recipient}")
    members = sorted(policy[recipient])
    for member in members:
        if member not in record:
            raise ValueError(f"{POLICY_MEMBER_NOT_IN_RECORD}: {member}")
    # One member at a time in sorted order so the first refusal is the same in
    # every language; the final call builds the envelope.
    for member in members:
        build_disclosure_envelope(capsule, {member: record[member]})
    return build_disclosure_envelope(capsule, {member: record[member] for member in members})
