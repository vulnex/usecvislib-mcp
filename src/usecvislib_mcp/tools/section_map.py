#
# VULNEX -Universal Security Visualization Library-
#
# File: tools/section_map.py
# Author: Simon Roses Femerling
# Created: 2026-12-01
# Last Modified: 2026-12-01
# Version: 0.6.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""MCP tools for section maps: a binary's sections and segments with their entropy.

New in usecvislib 0.7.0.
"""

import json

from usecvislib import SectionMap

from ..helpers import build_and_analyze, build_visualization, format_error, log_tool_call
from ..server import mcp

SECTION_MAP_FORMATS = ("png", "pdf", "svg", "html")


@mcp.tool()
@log_tool_call
async def generate_section_map(
    config: dict,
    format: str = "png",
    style: str = "sv_default",
    details: str = "full",
):
    """Generate a section map: a binary's sections and load segments with their entropy.

    One row per region: name (segments bold), offset (hex), size, flags and a
    0-8 bits/byte entropy bar colored by band, under a verdict line. The entropy
    comes from the config (measured by your own tool); the binary is never read.
    The config has a 'sections' table (title, verdict as a string or {text,
    status = ok | warn | bad | info, tooltip, attrs}, max_rows, size_format =
    bytes | human, notes = {small_sample, too_small} footnote wording), optional
    'bands' ([upper bound, label, color] ascending to 8.0; default <4.0 / 6.5 /
    7.2 / 8.0) and 'regions' (name, kind = section | segment, offset, size,
    flags, entropy or null for "too small", small_sample = true for a lighter
    bar marked *, tooltip, attrs = your own data-* attributes).

    Always drawn by the SVG engine; there is no dot output.

    Args:
        config: Section map configuration dict.
        format: png, pdf, svg, or html (the interactive page).
        style: sv_default, sv_dark, sv_print, sv_corporate or sv_minimal.
        details: format='html' only: full (default) or minimal (labels, kinds and
               structure, for sharing).
    """
    try:
        if format not in SECTION_MAP_FORMATS:
            raise ValueError(
                f"Invalid format '{format}'. Allowed: {', '.join(SECTION_MAP_FORMATS)}"
            )
        return await build_visualization(
            SectionMap,
            config,
            "section_map",
            fmt=format,
            styleid=style,
            render_engine="svg",
            details=details,
        )
    except Exception as e:
        return format_error(e)


@mcp.tool()
@log_tool_call
async def validate_section_map(config: dict) -> str:
    """Validate a section map configuration: bands (ascending, ending at 8.0),
    entropy outside 0-8, offsets and sizes, refused attrs.

    Args:
        config: Section map configuration to validate.

    Returns:
        JSON with 'valid' boolean and 'errors' list.
    """
    try:
        result = await build_and_analyze(SectionMap, config, "validate")
        errors = json.loads(result)
        return json.dumps({"valid": len(errors) == 0, "errors": errors}, indent=2, default=str)
    except Exception as e:
        return format_error(e)


@mcp.tool()
@log_tool_call
async def get_section_map_stats(config: dict) -> str:
    """Get section map statistics: regions, sections, segments, regions per entropy
    band, small-sample and too-small counts, the highest entropy and the regions in
    the top band (e.g. compressed or encrypted: a packing hint).

    Args:
        config: Section map configuration to analyze.
    """
    try:
        return await build_and_analyze(SectionMap, config, "get_stats")
    except Exception as e:
        return format_error(e)
