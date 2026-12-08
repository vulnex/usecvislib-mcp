#
# VULNEX -Universal Security Visualization Library-
#
# File: tools/control_flow.py
# Author: Simon Roses Femerling
# Created: 2026-12-03
# Last Modified: 2026-12-03
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""MCP tools for control flow graphs (binary / reverse engineering, mode 14)."""

import json

from usecvislib import ControlFlowGraph
from usecvislib.controlflow import CODE_LEVELS, SUPPORTED_VIEWS
from usecvislib.importers.radare2 import import_exports

from ..config import get_max_config_size
from ..helpers import (
    build_and_analyze,
    build_visualization,
    check_rate_limit,
    format_error,
    grouping_options,
    log_tool_call,
    run_with_timeout,
    validate_int_range,
)
from ..server import mcp

# Path search bounds (as the API's /control-flow/paths)
MAX_PATHS_LIMIT = 50
MAX_LENGTH_LIMIT = 1000
PATH_TIMEOUT = 5.0
MAX_RADIUS = 20
IMPORT_TOOLS = frozenset({"radare2", "rizin"})


def _view_options(
    view: str,
    function: str,
    code: str,
    focus: str,
    radius: int,
    group_by: str,
    collapse: str | list[str] | bool | None = None,
    max_nodes: int | None = None,
) -> dict:
    """The drawing options, checked (the library raises on the rest)."""
    if view not in SUPPORTED_VIEWS:
        raise ValueError(f"Invalid view '{view}'. Allowed: {', '.join(SUPPORTED_VIEWS)}")
    if code not in CODE_LEVELS:
        raise ValueError(f"Invalid code '{code}'. Allowed: {', '.join(CODE_LEVELS)}")
    options: dict = {"view": view, "code": code, "focus": focus or "all"}
    options["radius"] = validate_int_range(radius, "radius", 0, MAX_RADIUS)
    if function:
        options["function"] = function
    if group_by:
        options["group_by"] = group_by
    options.update(grouping_options("", collapse, max_nodes))
    return options


@mcp.tool()
@log_tool_call
async def generate_control_flow(
    config: dict,
    format: str = "png",
    style: str = "cf_default",
    view: str = "function",
    function: str = "",
    code: str = "auto",
    focus: str = "all",
    radius: int = 2,
    group_by: str = "",
    collapse: str | list[str] | bool | None = None,
    max_nodes: int | None = None,
    render_engine: str = "graphviz",
    details: str = "full",
):
    """Generate a control flow graph (one function's basic blocks, or the call graph).

    The config has a 'cfg' header (name, binary, arch, entry), 'functions'
    (id, name, address; 'blocks' with id, address, instructions, calls,
    indirect, tail_call; 'edges' with from, to, type = true / false / jump /
    fall / switch / exception, label), optional top-level 'calls', and
    an optional 'analysis' section (sinks, sources, ignore, report_fortified).
    Calls to dangerous APIs (memcpy, system, ...) are marked as sinks and
    input APIs (recv, read, ...) as sources, from the library's API catalog.
    Use import_control_flow to turn a radare2 / rizin export into a config.

    Args:
        config: Control flow graph configuration dict.
        format: png, pdf, svg, dot (Graphviz only) or html (interactive page,
               render_engine='svg').
        style: Style preset (cf_default, cf_dark, cf_print, cf_minimal, cf_ida;
               sv_default, sv_dark, sv_print, sv_corporate, sv_minimal with the
               SVG engine).
        view: function (default: blocks of one function) or callgraph.
        function: function view: the function drawn (id); default the entry.
        code: instruction lines per block: auto (by block count), full,
               short (first and last), none.
        focus: function view: all, sinks (blocks on paths from the entry to
               dangerous calls), or a block id / address (its neighbourhood).
        radius: blocks drawn around a focus block (0 to 20).
        group_by: callgraph: cluster functions (library, section, prefix; default:
               imports by library).
        collapse: callgraph: draw groups as one summary card: "none", "all" (or
               true), "auto" (largest first until max_nodes), or group names.
        max_nodes: callgraph: node target for collapse="auto" (default 300).
        render_engine: graphviz (default) or svg.
        details: format='html' only: full (default) or minimal (no instructions,
               for sharing).
    """
    try:
        options = _view_options(view, function, code, focus, radius, group_by, collapse, max_nodes)
        return await build_visualization(
            ControlFlowGraph,
            config,
            "control_flow",
            fmt=format,
            styleid=style,
            render_engine=render_engine,
            details=details,
            **options,
        )
    except Exception as e:
        return format_error(e)


@mcp.tool()
@log_tool_call
async def validate_control_flow(config: dict) -> str:
    """Validate a control flow graph configuration and return any errors / warnings.

    Args:
        config: Control flow graph configuration to validate.

    Returns:
        JSON with 'valid' boolean and 'errors' list.
    """
    try:
        result = await build_and_analyze(ControlFlowGraph, config, "validate")
        errors = json.loads(result)
        return json.dumps({"valid": len(errors) == 0, "errors": errors}, indent=2, default=str)
    except Exception as e:
        return format_error(e)


@mcp.tool()
@log_tool_call
async def get_control_flow_stats(config: dict) -> str:
    """Get control flow statistics: per function blocks, edges, cyclomatic
    complexity, loops (header, depth), irreducible cycles, unreachable blocks,
    indirect jumps and tail calls; the call graph (fan-in / fan-out, recursion,
    externals by library); dangerous calls (sinks), input calls (sources) and
    fortified calls; and the precomputed paths to sinks.

    Paths are control-flow reachability, not data flow: a path says the code
    can get from one place to another, not that input does.

    Args:
        config: Control flow graph configuration to analyze.
    """
    try:
        return await build_and_analyze(ControlFlowGraph, config, "get_stats")
    except Exception as e:
        return format_error(e)


@mcp.tool()
@log_tool_call
async def find_control_flow_paths(
    config: dict,
    source: str,
    target: str,
    function: str = "",
    avoid: list[str] | None = None,
    max_paths: int = 10,
    max_length: int = 200,
) -> str:
    """Find simple paths, shortest first, between two blocks of a function or
    between two functions in the call graph.

    This is control-flow reachability, not data flow (not taint analysis): a
    path says the code can get there, not that input does. Typical use: from
    the entry block to a block calling a sink, avoiding the block with the
    length check, to see whether the check can be bypassed.

    Args:
        config: Control flow graph configuration.
        source: Start block (id, global id 'function::block', or address), or
                a function id when 'function' is empty.
        target: End block (or function).
        function: Search the blocks of this function; empty: the call graph.
        avoid: Blocks (or functions) a path must not pass.
        max_paths: Paths returned (1 to 50).
        max_length: Longest path, in nodes (1 to 1000). The search also stops
                after 5 seconds; 'truncated' says a bound was hit.

    Returns:
        JSON with 'paths' (lists of ids), 'truncated', 'kind', 'source',
        'target', 'avoid' and, for a function, 'function'.
    """
    try:
        bounds = {
            "max_paths": validate_int_range(max_paths, "max_paths", 1, MAX_PATHS_LIMIT),
            "max_length": validate_int_range(max_length, "max_length", 1, MAX_LENGTH_LIMIT),
            "timeout": PATH_TIMEOUT,
        }
        avoided = [str(a) for a in avoid or []]
        if function:
            return await build_and_analyze(
                ControlFlowGraph,
                config,
                "find_paths",
                function=function,
                source=source,
                target=target,
                avoid=avoided,
                **bounds,
            )
        return await build_and_analyze(
            ControlFlowGraph,
            config,
            "find_function_paths",
            source=source,
            target=target,
            avoid=avoided,
            **bounds,
        )
    except Exception as e:
        return format_error(e)


@mcp.tool()
@log_tool_call
async def import_control_flow(
    export: str,
    tool: str = "radare2",
    functions: list[str] | None = None,
    runtime: bool = False,
) -> str:
    """Turn a radare2 / rizin JSON export into a control flow graph config.

    The export is parsed, never run. Produce it with (both tools):
    r2 -q -c 'aaa; aflj; afbj @@F; pdfj @@F' ./binary > export.json
    (or rizin -q -c ...); radare2 agfj / agCj and rizin 'agC json' output are
    read too. rizin's 'agf json' text graph has no branch types and is refused.
    For Ghidra, run the exporter script scripts/ghidra/ExportControlFlow.py
    from the usecvislib repository: it writes the config directly.

    Args:
        export: The tool's JSON output (one or more JSON documents, as text).
        tool: radare2 or rizin (both read by the same importer).
        functions: Keep only these functions' blocks (id, name or address);
                   their callees stay as external nodes. Use it to keep a large
                   binary's config small.
        runtime: Keep the C runtime's start-up code (_init, _start,
                 register_tm_clones, ...) and PLT stubs, left out by default.

    Returns:
        JSON with 'config' (ready for the other control flow tools), 'entry',
        'functions' (with blocks) and 'external' (called functions without
        blocks).
    """
    try:
        if tool not in IMPORT_TOOLS:
            raise ValueError(f"Invalid tool '{tool}'. Allowed: {', '.join(sorted(IMPORT_TOOLS))}")
        # An export holds every function's disassembly: allow 4x the config limit
        limit = 4 * get_max_config_size()
        if len(export) > limit:
            raise ValueError(f"Export size ({len(export)} bytes) exceeds maximum ({limit} bytes)")
        check_rate_limit("import_control_flow")
        only = [str(f) for f in functions] if functions else None
        config = await run_with_timeout(lambda: import_exports(export, only=only, runtime=runtime))
        with_blocks = sum(1 for fn in config["functions"] if not fn.get("external"))
        result = {
            "config": config,
            "entry": config["cfg"].get("entry"),
            "functions": with_blocks,
            "external": len(config["functions"]) - with_blocks,
        }
        return json.dumps(result, indent=2, default=str)
    except Exception as e:
        return format_error(e)
