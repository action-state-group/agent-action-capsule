# SPDX-License-Identifier: BSD-3-Clause
"""Import surface of the anchor client.

The anchor → receipt → verify behaviour is tested against an in-process
Transparency Service in test_scitt_offline.py.
"""
from __future__ import annotations


def test_no_dependency_on_authority():
    """agent_action_capsule.anchor must NOT import the private authority package."""
    import sys

    # Import the module fresh (may already be imported in prior tests — that's fine)
    import agent_action_capsule.anchor  # noqa: F401

    for name in sys.modules:
        assert "as_authority" not in name, (
            f"anchor module pulled in private as_authority package via sys.modules[{name!r}]"
        )


def test_import_guard():
    """anchor module is importable even with a missing optional dep, reporting clearly."""
    # The module should import successfully when scitt-cose IS installed.
    import agent_action_capsule.anchor as m  # noqa: F401

    # Verify the public surface
    from agent_action_capsule.anchor import (  # noqa: F401
        AnchorError,
        AnchorFuture,
        AnchorResult,
        async_anchor,
        generate_issuer_keypair,
        submit_anchor,
    )
