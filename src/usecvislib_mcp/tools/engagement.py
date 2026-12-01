#
# VULNEX -Universal Security Visualization Library-
#
# File: tools/engagement.py
# Author: Simon Roses Femerling
# Created: 2026-12-01
# Last Modified: 2026-12-01
# Version: 0.6.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""MCP tools for engagements: the pictures of one assessment, built and linked together.

New in usecvislib 0.7.0. Each picture is an SVG-engine visualization of one
configuration; building the engagement links what the pictures share (CVE,
CWE, MITRE ATT&CK and ATLAS ids, same-named elements), so a reader can go
from an element in one picture to where it appears in the others.
"""

import json
import re
import tempfile
from pathlib import Path

from usecvislib.engagement import Engagement

from ..helpers import (
    DETAIL_LEVELS,
    check_rate_limit,
    format_error,
    log_tool_call,
    run_with_timeout,
    validate_config_size,
)
from ..output import OutputHandler
from ..server import mcp

ENGAGEMENT_FORMATS = ("html", "json")
_PICTURE_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_PICTURE_KEYS = frozenset({"id", "module", "config", "title", "style", "options"})


def _write_manifest(
    folder: Path,
    name: str,
    description: str,
    pictures: list[dict],
    link_labels: bool,
    ignore_labels: list[str] | None,
) -> dict:
    """Write each picture's inline config to ``folder`` and return the manifest data."""
    if not isinstance(pictures, list) or not pictures:
        raise ValueError("pictures must be a non-empty list")
    validate_config_size({"pictures": pictures})
    listed = []
    for n, picture in enumerate(pictures, 1):
        if not isinstance(picture, dict):
            raise ValueError(f"Picture {n} must be an object")
        unknown = set(picture) - _PICTURE_KEYS
        if unknown:
            raise ValueError(f"Picture {n} has unknown key(s): {', '.join(sorted(unknown))}")
        pid = picture.get("id")
        if not isinstance(pid, str) or not _PICTURE_ID.match(pid):
            raise ValueError(f"Picture {n} needs an id of letters, digits, '_' or '-' (at most 64)")
        config = picture.get("config")
        if not isinstance(config, dict):
            raise ValueError(f"Picture '{pid}' needs its configuration as an object in 'config'")
        (folder / f"{pid}.json").write_text(json.dumps(config), encoding="utf-8")
        listed.append({**picture, "config": f"{pid}.json"})
    engagement: dict = {"name": name, "link_labels": link_labels}
    if description:
        engagement["description"] = description
    if ignore_labels:
        engagement["ignore_labels"] = list(ignore_labels)
    return {"engagement": engagement, "pictures": listed}


@mcp.tool()
@log_tool_call
async def generate_engagement(
    name: str,
    pictures: list[dict],
    description: str = "",
    link_labels: bool = True,
    ignore_labels: list[str] | None = None,
    format: str = "html",
    details: str = "full",
):
    """Build the pictures of one assessment together and link what they share.

    Every picture is drawn by the SVG engine with its interactive model. The
    engagement indexes what the pictures share: CVE, CWE, MITRE ATT&CK and ATLAS
    ids found in an element's text, and elements with the same label (the web
    server of the threat model is the attack graph's web server). An element's
    details then list where else it appears ("Also in"), one click away.

    Args:
        name: Engagement name, e.g. "ACME external assessment".
        pictures: The pictures, each {"id", "module", "config", "title"?,
            "style"?, "options"?}: id of letters, digits, '_' or '-'; module one
            of attack_tree, threat_model, attack_graph, privilege_gradient,
            component_diagram, dependency_graph, kill_chain, incident_timeline,
            vuln_tree, maestro, matrix; config the module's configuration
            object (as for its generate_* tool); options the module's drawing
            options (mode, group_by, collapse, max_nodes, keep, keep_ids, axis,
            time_format). At most 20 pictures.
        description: Optional description.
        link_labels: False links pictures by ids only (CVE, CWE, ATT&CK, ATLAS),
            not by same-named elements.
        ignore_labels: Names that are not the same thing across pictures
            (e.g. ["Internet"]), left out of the label links.
        format: html (one offline page with a tab per picture and the links) or
            json (every picture's SVG and model plus the shared references).
        details: full (default), or minimal (labels, kinds, severity and structure).
    """
    try:
        if format not in ENGAGEMENT_FORMATS:
            raise ValueError(f"Invalid format '{format}'. Allowed: {', '.join(ENGAGEMENT_FORMATS)}")
        if details not in DETAIL_LEVELS:
            raise ValueError(
                f"Invalid details '{details}'. Allowed: {', '.join(sorted(DETAIL_LEVELS))}"
            )
        check_rate_limit("engagement")
        handler = OutputHandler()
        output_path = handler.make_output_path("engagement", format)

        def _sync_build() -> str:
            with tempfile.TemporaryDirectory() as tmp:
                manifest = _write_manifest(
                    Path(tmp), name, description, pictures, link_labels, ignore_labels
                )
                engagement = Engagement(manifest, base_dir=tmp)
                errors = engagement.validate()
                if errors:
                    raise ValueError("; ".join(errors))
                if format == "html":
                    text = engagement.build_html(details=details)
                else:
                    text = json.dumps(engagement.build(details=details), ensure_ascii=False)
            Path(output_path).write_text(text, encoding="utf-8")
            return output_path

        return handler.format_result(await run_with_timeout(_sync_build), format)
    except Exception as e:
        return format_error(e)


@mcp.tool()
@log_tool_call
async def validate_engagement(
    name: str,
    pictures: list[dict],
    description: str = "",
    link_labels: bool = True,
    ignore_labels: list[str] | None = None,
) -> str:
    """Validate an engagement: its pictures (ids, modules, options) and each picture's
    configuration, with the same arguments as generate_engagement.

    Returns:
        JSON with 'valid' boolean and 'errors' list.
    """
    try:
        check_rate_limit("engagement")

        def _sync_validate() -> list[str]:
            with tempfile.TemporaryDirectory() as tmp:
                manifest = _write_manifest(
                    Path(tmp), name, description, pictures, link_labels, ignore_labels
                )
                return Engagement(manifest, base_dir=tmp).validate()

        errors = await run_with_timeout(_sync_validate)
        return json.dumps({"valid": not errors, "errors": errors}, indent=2, default=str)
    except Exception as e:
        return format_error(e)
