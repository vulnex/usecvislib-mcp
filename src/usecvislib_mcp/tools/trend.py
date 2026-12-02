#
# VULNEX -Universal Security Visualization Library-
#
# File: tools/trend.py
# Author: Simon Roses Femerling
# Created: 2026-12-02
# Last Modified: 2026-12-02
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""MCP tools for trend charts: metrics over time across snapshots."""

import json

from usecvislib import TrendChart

from ..helpers import build_and_analyze, build_visualization, format_error, log_tool_call
from ..server import mcp

TREND_FORMATS = ("png", "pdf", "svg")


@mcp.tool()
@log_tool_call
async def generate_trend_chart(
    config: dict,
    format: str = "png",
    style: str = "tr_default",
) -> str:
    """Generate a trend chart: how metrics evolve across snapshots.

    One panel per metric, all sharing the time axis (hosts, vulnerabilities by
    severity, exploitable paths...). Series that name the same 'panel' are drawn
    together, and a panel can stack its series. The config has a 'trend' section
    (name), 'series' (name, unit, kind line|area|step|bar, panel, severity or
    color, points = [{t: ISO-8601 time, value}]) and/or tidy 'rows'
    ({t, metric, value}, one per value), and optional 'panels' by name
    ({stacked, unit}). Drawn with Matplotlib (no SVG engine, no interactive page).

    Args:
        config: Trend chart configuration dict.
        format: Output format: png, pdf, or svg.
        style: Style preset ID: tr_default, tr_light, tr_dark, tr_print,
               tr_minimal, tr_corporate.
    """
    try:
        if format not in TREND_FORMATS:
            allowed = ", ".join(TREND_FORMATS)
            raise ValueError(f"Invalid format '{format}' for a trend chart. Allowed: {allowed}")
        return await build_visualization(
            TrendChart, config, "trend_chart", fmt=format, styleid=style
        )
    except Exception as e:
        return format_error(e)


@mcp.tool()
@log_tool_call
async def validate_trend_chart(config: dict) -> str:
    """Validate a trend chart configuration and return any errors.

    Reports a config with no series, series without points, repeated series
    names and unknown kinds.

    Args:
        config: Trend chart configuration to validate.

    Returns:
        JSON with 'valid' boolean and 'errors' list.
    """
    try:
        result = await build_and_analyze(TrendChart, config, "validate")
        errors = json.loads(result)
        return json.dumps({"valid": len(errors) == 0, "errors": errors}, indent=2, default=str)
    except Exception as e:
        return format_error(e)


@mcp.tool()
@log_tool_call
async def get_trend_stats(config: dict) -> str:
    """Get trend chart statistics: series, panels and points, the time span,
    and per series its unit, panel, first, last, min, max and change (last - first).

    Args:
        config: Trend chart configuration to analyze.
    """
    try:
        return await build_and_analyze(TrendChart, config, "get_stats")
    except Exception as e:
        return format_error(e)
