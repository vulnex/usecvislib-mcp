#
# VULNEX -Universal Security Visualization Library-
#
# File: tools/matrix.py
# Author: Simon Roses Femerling
# Created: 2026-12-01
# Last Modified: 2026-12-01
# Version: 0.6.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""MCP tools for matrix / scorecard charts (usecvislib 0.7.0, mode 13)."""

import json

from usecvislib import MatrixChart

from ..helpers import build_and_analyze, build_visualization, format_error, log_tool_call
from ..server import mcp

MATRIX_FORMATS = ("png", "pdf", "svg", "html")


@mcp.tool()
@log_tool_call
async def generate_matrix(
    config: dict,
    format: str = "png",
    style: str = "sv_default",
    details: str = "full",
):
    """Generate a matrix / scorecard: rows by columns, each cell in a named state.

    Suits hardening scorecards (binaries by mitigations), control coverage,
    compliance and ATT&CK mitigation-by-asset grids. The config has a 'matrix'
    table (name, row_header, optional columns order, column_labels,
    column_tooltips, default_state for cells a row leaves out, worst_state,
    cell_text = label | letter | none), optional 'states' keyed by id (label,
    color, text_color; listed best to worst; default: present, partial,
    absent, unknown, na) and 'rows' (id, label, tooltip, attrs, cells: column
    id -> a state or {state, tooltip, attrs}). attrs are your own data-*
    attributes on the drawn row or cell.

    Always drawn by the SVG engine (interactive, self-contained SVG; png/pdf via
    cairosvg); there is no dot output.

    Args:
        config: Matrix configuration dict.
        format: png, pdf, svg, or html (the interactive page).
        style: sv_default, sv_dark, sv_print, sv_corporate or sv_minimal.
        details: format='html' only: full (default) or minimal (labels, kinds and
               structure, for sharing).
    """
    try:
        if format not in MATRIX_FORMATS:
            raise ValueError(f"Invalid format '{format}'. Allowed: {', '.join(MATRIX_FORMATS)}")
        return await build_visualization(
            MatrixChart,
            config,
            "matrix",
            fmt=format,
            styleid=style,
            render_engine="svg",
            details=details,
        )
    except Exception as e:
        return format_error(e)


@mcp.tool()
@log_tool_call
async def validate_matrix(config: dict) -> str:
    """Validate a matrix configuration: unknown states or columns, duplicate rows,
    colliding cell ids, refused attrs.

    Args:
        config: Matrix configuration to validate.

    Returns:
        JSON with 'valid' boolean and 'errors' list.
    """
    try:
        result = await build_and_analyze(MatrixChart, config, "validate")
        errors = json.loads(result)
        return json.dumps({"valid": len(errors) == 0, "errors": errors}, indent=2, default=str)
    except Exception as e:
        return format_error(e)


@mcp.tool()
@log_tool_call
async def get_matrix_stats(config: dict) -> str:
    """Get matrix statistics: rows, columns, cells, cells per state, per column and
    per row, the worst state, its cell count and the weakest columns (most cells in
    the worst state).

    Args:
        config: Matrix configuration to analyze.
    """
    try:
        return await build_and_analyze(MatrixChart, config, "get_stats")
    except Exception as e:
        return format_error(e)
