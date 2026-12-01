#
# VULNEX -Universal Security Visualization Library-
#
# File: tests/test_tools_section_map.py
# Author: Simon Roses Femerling
# Created: 2026-12-01
# Last Modified: 2026-12-01
# Version: 0.6.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Tests for the section map tools."""

import json
from pathlib import Path

import pytest


@pytest.mark.asyncio
@pytest.mark.parametrize("fmt", ["svg", "png", "html"])
async def test_generate_section_map(sample_section_map_config, fmt):
    from usecvislib_mcp.tools.section_map import generate_section_map

    parsed = json.loads(await generate_section_map(sample_section_map_config, format=fmt))
    assert "error" not in parsed, parsed
    path = Path(parsed["output_path"])
    assert path.stat().st_size > 0
    if fmt == "svg":
        svg = path.read_text(encoding="utf-8")
        assert "usv-region" in svg and "too small" in svg and "5.63*" in svg
        assert 'data-record="s-1"' in svg


@pytest.mark.asyncio
async def test_generate_section_map_rejects_dot(sample_section_map_config):
    from usecvislib_mcp.tools.section_map import generate_section_map

    parsed = json.loads(await generate_section_map(sample_section_map_config, format="dot"))
    assert parsed["error"] == "ValueError"


@pytest.mark.asyncio
async def test_validate_section_map(sample_section_map_config):
    from usecvislib_mcp.tools.section_map import validate_section_map

    assert json.loads(await validate_section_map(sample_section_map_config))["valid"] is True
    bad = {**sample_section_map_config, "bands": [[8.0, "a", "#000"], [5.0, "b", "#111"]]}
    parsed = json.loads(await validate_section_map(bad))
    assert parsed["valid"] is False and "bands" in parsed["errors"][0]


@pytest.mark.asyncio
async def test_get_section_map_stats(sample_section_map_config):
    from usecvislib_mcp.tools.section_map import get_section_map_stats

    stats = json.loads(await get_section_map_stats(sample_section_map_config))
    assert (stats["regions"], stats["too_small"], stats["small_sample"]) == (3, 1, 1)
    assert stats["top_band_regions"] == ["LOAD[3]"]


@pytest.mark.asyncio
async def test_section_map_interactive_model(sample_section_map_config):
    from usecvislib_mcp.tools.interactive import get_interactive_model

    model = json.loads(await get_interactive_model("section_map", sample_section_map_config))
    assert (
        model["module"] == "sectionmap" and model["views"]["top_band"] == "compressed or encrypted"
    )
