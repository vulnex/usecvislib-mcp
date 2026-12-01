#
# VULNEX -Universal Security Visualization Library-
#
# File: tools/timeline.py
# Author: Simon Roses Femerling
# Created: 2026-10-06
# Last Modified: 2026-10-06
# Version: 0.5.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""MCP tools for incident timeline visualization and response metrics."""

import json

from usecvislib import IncidentTimeline
from usecvislib.timeline import SUPPORTED_AXES, SUPPORTED_MODES, SUPPORTED_TIME_FORMATS

from ..helpers import build_and_analyze, build_visualization, format_error, log_tool_call
from ..server import mcp


@mcp.tool()
@log_tool_call
async def generate_incident_timeline(
    config: dict,
    format: str = "png",
    style: str = "tl_default",
    mode: str = "swimlane",
    render_engine: str = "graphviz",
    details: str = "full",
    axis: str = "",
    time_format: str = "",
):
    """Generate an incident timeline from a configuration dictionary.

    Plots the chronology of a security incident with severity markers, lanes,
    durations, ATT&CK technique tags and response-phase bands. The config
    should contain an 'incident' section (name, id, analyst), 'events' (id,
    timestamp ISO-8601, title, severity critical|high|medium|low|info, lane,
    optional duration, technique, source, attrs = your own data-* attributes on
    the drawn event) and optional 'phases' (name, start, end, color). For a
    program run of milliseconds to minutes use axis='relative' (or 'ordinal').

    Args:
        config: Incident timeline configuration dict.
        format: Output format — png, pdf, or svg (charts have no dot output).
        style: Style preset ID (tl_default, tl_light, tl_dark, tl_print,
               tl_minimal, tl_corporate; sv_default, sv_dark, sv_print,
               sv_corporate, sv_minimal with the SVG engine).
        mode: Layout — swimlane (default), gantt, vertical, or compact.
        render_engine: graphviz (default; the timeline is drawn with Matplotlib)
               or svg (the stdlib SVG engine: interactive, self-contained SVG).
        details: format='html' only (the interactive page, needs render_engine='svg'):
               full (default) or minimal (labels, kinds, severity and structure, for sharing).
        axis: time (clock time), relative (offsets from the first event, ticks from
               1 ms up: +0 ms, +200 ms, +5 s, +2:05) or ordinal (one slot per event in
               time order, for bursts in a long run; SVG engine, Matplotlib draws
               relative). "" keeps the config's incident.axis (default time).
        time_format: tick and vertical-mode labels: clock, relative (+0.42 s), none, or
               a strftime pattern such as "%H:%M:%S.%f". "" keeps the config's
               incident.time_format (default: clock, relative on a relative/ordinal axis).
    """
    try:
        if axis and axis not in SUPPORTED_AXES:
            raise ValueError(f"Invalid axis '{axis}'. Allowed: {', '.join(SUPPORTED_AXES)}")
        if time_format and "%" not in time_format and time_format not in SUPPORTED_TIME_FORMATS:
            raise ValueError(
                f"Invalid time_format '{time_format}'. Allowed: "
                f"{', '.join(SUPPORTED_TIME_FORMATS)} or a strftime pattern"
            )
        if mode not in SUPPORTED_MODES:
            raise ValueError(f"Invalid mode '{mode}'. Allowed: {', '.join(SUPPORTED_MODES)}")
        if format == "dot":
            raise ValueError("Format 'dot' is not available for timelines. Use png, pdf or svg.")
        return await build_visualization(
            IncidentTimeline,
            config,
            "incident_timeline",
            fmt=format,
            styleid=style,
            render_engine=render_engine,
            details=details,
            mode=mode,
            axis=axis or None,
            time_format=time_format or None,
        )
    except Exception as e:
        return format_error(e)


@mcp.tool()
@log_tool_call
async def validate_incident_timeline(config: dict) -> str:
    """Validate an incident timeline configuration and return any errors.

    Args:
        config: Incident timeline configuration to validate.

    Returns:
        JSON with 'valid' boolean and 'errors' list.
    """
    try:
        result = await build_and_analyze(IncidentTimeline, config, "validate")
        errors = json.loads(result)
        return json.dumps({"valid": len(errors) == 0, "errors": errors}, indent=2, default=str)
    except Exception as e:
        return format_error(e)


@mcp.tool()
@log_tool_call
async def get_incident_timeline_stats(config: dict) -> str:
    """Get incident timeline statistics — event and phase counts, lanes, time
    span, severity distribution, response metrics (time to detect, contain
    and recover from the phase bands) and ATT&CK-tagged events.

    Args:
        config: Incident timeline configuration to analyze.
    """
    try:
        return await build_and_analyze(IncidentTimeline, config, "get_stats")
    except Exception as e:
        return format_error(e)
