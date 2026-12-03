#
# VULNEX -Universal Security Visualization Library-
#
# File: tests/test_tools_control_flow.py
# Author: Simon Roses Femerling
# Created: 2026-12-03
# Last Modified: 2026-12-03
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Tests for control flow graph tools."""

import json
from pathlib import Path

import pytest

from tests.conftest import skip_no_control_flow, skip_no_graphviz

pytestmark = skip_no_control_flow

# A radare2 export as the tools write it: aflj, then afbj and pdfj of one function
R2_EXPORT = "\n".join(
    json.dumps(doc)
    for doc in (
        [{"offset": 4096, "name": "sym.check", "size": 12}],
        [
            {"addr": 4096, "size": 4, "jump": 4104, "fail": 4100, "ninstr": 1},
            {"addr": 4100, "size": 4, "jump": 4104, "ninstr": 1},
            {"addr": 4104, "size": 4, "ninstr": 1},
        ],
        {
            "name": "sym.check",
            "addr": 4096,
            "size": 12,
            "ops": [
                {"offset": 4096, "disasm": "jz 0x1008", "type": "cjmp"},
                {"offset": 4100, "disasm": "call sym.imp.system", "type": "call"},
                {"offset": 4104, "disasm": "ret", "type": "ret"},
            ],
        },
    )
)


@skip_no_graphviz
@pytest.mark.asyncio
@pytest.mark.parametrize("view", ["function", "callgraph"])
@pytest.mark.parametrize("render_engine", ["graphviz", "svg"])
async def test_generate_control_flow(sample_control_flow_config, view, render_engine):
    from usecvislib_mcp.tools.control_flow import generate_control_flow

    parsed = json.loads(
        await generate_control_flow(
            sample_control_flow_config, format="svg", view=view, render_engine=render_engine
        )
    )
    assert "error" not in parsed, parsed
    assert Path(parsed["output_path"]).stat().st_size > 0


@pytest.mark.asyncio
async def test_generate_control_flow_svg_engine_options(sample_control_flow_config):
    from usecvislib_mcp.tools.control_flow import generate_control_flow

    parsed = json.loads(
        await generate_control_flow(
            sample_control_flow_config,
            format="svg",
            style="sv_dark",
            focus="sinks",
            code="short",
            render_engine="svg",
        )
    )
    assert "error" not in parsed, parsed
    assert "memcpy" in Path(parsed["output_path"]).read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_generate_control_flow_collapse(sample_control_flow_config):
    from usecvislib_mcp.tools.control_flow import generate_control_flow

    parsed = json.loads(
        await generate_control_flow(
            sample_control_flow_config,
            format="svg",
            view="callgraph",
            collapse="all",
            render_engine="svg",
        )
    )
    assert "error" not in parsed, parsed
    svg = Path(parsed["output_path"]).read_text(encoding="utf-8")
    assert "libc.so.6" in svg and "collapsed" in svg


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kwargs", [{"view": "forest"}, {"code": "all"}, {"radius": 99}, {"function": "nope"}]
)
async def test_generate_control_flow_rejects_bad_options(sample_control_flow_config, kwargs):
    from usecvislib_mcp.tools.control_flow import generate_control_flow

    parsed = json.loads(
        await generate_control_flow(
            sample_control_flow_config, format="svg", render_engine="svg", **kwargs
        )
    )
    assert "error" in parsed


@pytest.mark.asyncio
async def test_validate_control_flow(sample_control_flow_config):
    from usecvislib_mcp.tools.control_flow import validate_control_flow

    parsed = json.loads(await validate_control_flow(sample_control_flow_config))
    assert parsed["valid"] is True, parsed
    broken = json.loads(json.dumps(sample_control_flow_config))
    broken["functions"][1]["edges"].append({"from": "b0", "to": "b9", "type": "jump"})
    parsed = json.loads(await validate_control_flow(broken))
    assert parsed["valid"] is False and any("b9" in e for e in parsed["errors"])


@pytest.mark.asyncio
async def test_get_control_flow_stats(sample_control_flow_config):
    from usecvislib_mcp.tools.control_flow import get_control_flow_stats

    parsed = json.loads(await get_control_flow_stats(sample_control_flow_config))
    assert parsed["functions"]["parse_packet"]["complexity"] == 2
    assert "memcpy" in json.dumps(parsed["sinks"]) and "recv" in json.dumps(parsed["sources"])


@pytest.mark.asyncio
async def test_find_control_flow_paths(sample_control_flow_config):
    from usecvislib_mcp.tools.control_flow import find_control_flow_paths

    config = sample_control_flow_config
    parsed = json.loads(await find_control_flow_paths(config, "b0", "b2", function="parse_packet"))
    assert [len(p) for p in parsed["paths"]] == [2, 3] and "not data flow" in parsed["kind"]
    parsed = json.loads(
        await find_control_flow_paths(config, "b0", "b2", function="parse_packet", avoid=["b1"])
    )
    assert len(parsed["paths"]) == 1
    parsed = json.loads(await find_control_flow_paths(config, "main", "memcpy"))
    assert parsed["paths"] == [["main", "parse_packet", "memcpy"]]
    parsed = json.loads(await find_control_flow_paths(config, "main", "memcpy", max_paths=99))
    assert "error" in parsed


@pytest.mark.asyncio
async def test_import_control_flow():
    from usecvislib_mcp.tools.control_flow import (
        get_control_flow_stats,
        import_control_flow,
    )

    parsed = json.loads(await import_control_flow(R2_EXPORT, tool="rizin"))
    assert "error" not in parsed, parsed
    assert parsed["entry"] == "sym.check" and parsed["functions"] == 1 and parsed["external"] == 1
    edges = {(e["from"], e["to"], e["type"]) for e in parsed["config"]["functions"][0]["edges"]}
    assert ("0x1000", "0x1008", "true") in edges and ("0x1000", "0x1004", "false") in edges
    stats = json.loads(await get_control_flow_stats(parsed["config"]))
    assert "system" in json.dumps(stats["sinks"])

    parsed = json.loads(await import_control_flow(R2_EXPORT, functions=["nope"]))
    assert "no exported function" in parsed["message"]
    parsed = json.loads(await import_control_flow(R2_EXPORT, tool="ghidra"))
    assert parsed["error"] == "ValueError"
    parsed = json.loads(await import_control_flow('{"nodes": [{"id": 0, "body": "x"}]}'))
    assert "afbj" in parsed["message"]


@pytest.mark.asyncio
async def test_render_drift_control_flow(sample_control_flow_config):
    from usecvislib_mcp.tools.analysis import render_drift

    new = json.loads(json.dumps(sample_control_flow_config))
    new["functions"][1]["blocks"][0]["instructions"] = ["cmp esi, 0x20", "ja 0x401040"]
    parsed = json.loads(
        await render_drift(
            sample_control_flow_config,
            new,
            viz_type="control_flow",
            format="svg",
            render_engine="svg",
            function="parse_packet",
        )
    )
    assert "error" not in parsed, parsed
    assert parsed["summary"]["modified"] >= 1
    parsed = json.loads(
        await render_drift(
            sample_control_flow_config, new, viz_type="control_flow", group_by="library"
        )
    )
    assert "error" in parsed


@pytest.mark.asyncio
async def test_interactive_model_control_flow(sample_control_flow_config):
    from usecvislib_mcp.tools.interactive import get_interactive_model

    parsed = json.loads(
        await get_interactive_model(
            "control_flow", sample_control_flow_config, options={"focus": "sinks", "code": "none"}
        )
    )
    assert "error" not in parsed, parsed
    assert parsed["nodes"]


@pytest.mark.asyncio
async def test_control_flow_schema_resource():
    from usecvislib_mcp.resources.schemas import get_control_flow_schema

    schema = json.loads(get_control_flow_schema())
    assert "cf_ida" in schema["styles"] and "not data flow" in schema["description"]
