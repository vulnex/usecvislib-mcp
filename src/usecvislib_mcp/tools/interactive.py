#
# VULNEX -Universal Security Visualization Library-
#
# File: tools/interactive.py
# Author: Simon Roses Femerling
# Created: 2026-11-26
# Last Modified: 2026-11-26
# Version: 0.6.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""MCP tool returning the interactive model of an SVG-engine picture (usecvislib 0.7.0).

The model lists every node, edge and group as drawn, with each module's
details (fields, threats, CVEs, incidents, mitigations), filter facets and
overlay views (attack paths, critical nodes, STRIDE, coverage, inversions,
cycles, impact, cross-layer chains, response metrics): what an assistant
needs to reason about a picture without parsing SVG.
"""

import importlib
import json
import tempfile
from pathlib import Path

from usecvislib import registry

from ..helpers import (
    DETAIL_LEVELS,
    check_rate_limit,
    format_error,
    grouping_options,
    log_tool_call,
    run_with_timeout,
    temp_config_file,
)
from ..output import OutputHandler
from ..server import mcp

# Module options the interactive model honours (the picture it describes is drawn with them)
OPTION_KEYS = frozenset(
    {
        "mode",
        "view",
        "group_by",
        "collapse",
        "max_nodes",
        "keep",
        "keep_ids",
        "axis",
        "time_format",
        "function",
        "code",
        "focus",
        "radius",
    }
)


def _svg_modules() -> dict[str, type]:
    modules = {m.key: m.load() for m in registry.svg_modules()}
    # SVG views with no CLI mode (usecvislib's registry.LIBRARY_VIEWS): the section map
    library_views = getattr(registry, "LIBRARY_VIEWS", {})
    if "SectionMap" in library_views:
        module_path, _, name = library_views["SectionMap"].partition(":")
        modules["section_map"] = getattr(importlib.import_module(module_path), name)
    return modules


def _module_and_options(module: str, details: str, options: dict | None) -> tuple[type, dict]:
    """The module's class and its checked drawing options (viz kwargs)."""
    modules = _svg_modules()
    if module not in modules:
        raise ValueError(f"Invalid module '{module}'. Allowed: {', '.join(sorted(modules))}")
    if details not in DETAIL_LEVELS:
        raise ValueError(
            f"Invalid details '{details}'. Allowed: {', '.join(sorted(DETAIL_LEVELS))}"
        )
    options = dict(options or {})
    unknown = set(options) - OPTION_KEYS
    if unknown:
        allowed = ", ".join(sorted(OPTION_KEYS))
        raise ValueError(f"Unknown option(s): {', '.join(sorted(unknown))}. Allowed: {allowed}")
    viz_kwargs = grouping_options(
        options.pop("group_by", ""),
        options.pop("collapse", None),
        options.pop("max_nodes", None),
        options.pop("keep", ""),
        options.pop("keep_ids", None),
    )
    viz_kwargs.update(options)  # mode / view / axis / time_format
    if module == "maestro":
        viz_kwargs["view"] = "graph"  # the SVG engine paints the agent graph view
    return modules[module], viz_kwargs


@mcp.tool()
@log_tool_call
async def get_interactive_model(
    module: str,
    config: dict,
    style: str = "",
    details: str = "full",
    options: dict | None = None,
) -> str:
    """Return the interactive model of a visualization: nodes, edges, groups, details, views.

    The model describes the SVG-engine picture exactly as drawn (ids match the
    SVG's data-node-id / data-from / data-to / data-group-id), so it suits
    questions like "which hosts reach the database?", "which techniques have
    no detection?" or "what threats target this data flow?". It includes:
    nodes (label, kind, severity, CVSS, group, facets, description, fields,
    lists such as threats, mitigations, CVEs or incidents), edges, groups
    (trust boundaries, zones, phases, layers, with members), facets, and
    module views: attack_paths and critical (attack graphs), stride (threat
    models), coverage (kill chains), impact (vuln trees), inversions
    (privilege gradients), cycles (dependency graphs), chains (MAESTRO),
    metrics (incident timelines), state and worst_state (matrices), band and
    top_band (section maps), paths to dangerous calls and path_search (control
    flow graphs: control-flow reachability, not data flow), and facet_labels
    (the wording of filter values).

    Args:
        module: attack_tree, threat_model, attack_graph, privilege_gradient,
            component_diagram, dependency_graph, kill_chain, incident_timeline,
            vuln_tree, maestro, matrix, control_flow or section_map.
        config: The module's configuration dict (as for its generate_* tool).
        style: SVG engine style preset (sv_default, sv_dark, ...); "" for the default.
        details: full (default), or minimal (labels, kinds, severity and structure).
        options: The module's drawing options: mode (incident_timeline: swimlane,
            gantt, vertical, compact; vuln_tree: tree, vulnerable_only,
            critical_path), axis / time_format (incident_timeline: time, relative,
            ordinal / clock, relative, none), group_by / collapse / max_nodes
            (attack_graph, privilege_gradient), keep / keep_ids
            (privilege_gradient), view / function / code / focus / radius
            (control_flow: function or callgraph, as for generate_control_flow).
            MAESTRO is always the graph view.

    Returns:
        The model as JSON (schema: usecvislib/models/interactive_model.schema.json).
    """
    try:
        cls, viz_kwargs = _module_and_options(module, details, options)
        check_rate_limit("interactive_model")

        def _sync_model() -> dict:
            with temp_config_file(config) as config_path, tempfile.TemporaryDirectory() as tmp:
                viz = cls(
                    inputfile=config_path,
                    outputfile=str(Path(tmp) / "model"),
                    format="svg",
                    styleid=style,
                    validate_paths=False,
                    render_engine="svg",
                    **viz_kwargs,
                )
                return viz.interactive_model(details=details)

        model = await run_with_timeout(_sync_model)
        return json.dumps(model, indent=2, ensure_ascii=False)
    except Exception as e:
        return format_error(e)


MAX_REDACT = 50
MAX_REPORT_TEXT = 500


@mcp.tool()
@log_tool_call
async def generate_html_report(
    module: str,
    config: dict,
    title: str = "",
    classification: str = "",
    footer: str = "",
    redact: list[str] | None = None,
    findings: bool = True,
    logo: str = "",
    style: str = "",
    details: str = "full",
    options: dict | None = None,
):
    """Write a picture as an HTML report: one offline page with the interactive picture
    and the module's findings tables.

    Findings per module: STRIDE threats (threat models); attack paths, critical
    nodes and vulnerabilities (attack graphs); coverage gaps (kill chains);
    privilege inversions; vulnerabilities and remediation (vuln trees);
    dependency cycles; events and response metrics (timelines); MAESTRO threats
    and cross-layer chains; attack-tree steps by CVSS; cells in the worst state
    (matrices); regions in the top entropy band (section maps). Each row selects
    its element in the picture.

    Args:
        module: attack_tree, threat_model, attack_graph, privilege_gradient,
            component_diagram, dependency_graph, kill_chain, incident_timeline,
            vuln_tree, maestro, matrix, control_flow or section_map.
        config: The module's configuration dict (as for its generate_* tool).
        title: Report title (default: the picture's title).
        classification: Banner at the top and bottom, e.g. "CONFIDENTIAL".
        footer: Footer text, e.g. client, engagement and date.
        redact: Field and list labels to leave out of details, findings and the
            embedded model, e.g. ["IP", "Owner"]; "description" drops descriptions.
            The drawn picture is not changed: keep values you must not share out
            of labels.
        findings: False leaves the findings tables out.
        logo: A base64 data:image URI (PNG, JPEG, GIF, SVG or WebP, at most 512 KB)
            for the header. File paths are not accepted.
        style: SVG engine style preset (sv_*); "" for the default.
        details: full (default), or minimal (labels, kinds, severity and structure).
        options: The module's drawing options, as for get_interactive_model.

    Returns:
        The HTML file (path or base64, by the server's output mode).
    """
    try:
        from usecvislib.svgengine.report import ReportOptions

        cls, viz_kwargs = _module_and_options(module, details, options)
        if logo and not logo.startswith("data:"):
            raise ValueError("logo must be a base64 data:image URI; file paths are not accepted")
        redact = list(redact or [])
        if len(redact) > MAX_REDACT or not all(isinstance(r, str) for r in redact):
            raise ValueError(f"redact must be a list of at most {MAX_REDACT} labels")
        for name, text in (
            ("title", title),
            ("classification", classification),
            ("footer", footer),
        ):
            if len(text) > MAX_REPORT_TEXT:
                raise ValueError(f"{name} is longer than {MAX_REPORT_TEXT} characters")
        report = ReportOptions(
            title=title or None,
            logo=logo or None,
            classification=classification or None,
            footer=footer or None,
            redact=redact,
            findings=findings,
        )
        report.logo_uri()  # check the logo before rendering
        check_rate_limit("html_report")
        handler = OutputHandler()
        output_path = handler.make_output_path(f"report_{module}", "html")

        def _sync_report() -> str:
            with temp_config_file(config) as config_path:
                viz = cls(
                    inputfile=config_path,
                    outputfile=str(Path(output_path).with_suffix("")),
                    format="html",
                    styleid=style,
                    validate_paths=False,
                    render_engine="svg",
                    **viz_kwargs,
                )
                viz.interactive_details = details
                viz.report_options = report
                viz.build()
            return output_path

        return handler.format_result(await run_with_timeout(_sync_report), "html")
    except Exception as e:
        return format_error(e)
