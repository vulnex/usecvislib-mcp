#
# VULNEX -Universal Security Visualization Library-
#
# File: tests/test_tools_matrix.py
# Author: Simon Roses Femerling
# Created: 2026-12-01
# Last Modified: 2026-12-01
# Version: 0.6.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Tests for the matrix / scorecard tools."""

import json
from pathlib import Path

import pytest

from tests.conftest import skip_no_matrix

pytestmark = skip_no_matrix


@pytest.mark.asyncio
@pytest.mark.parametrize("fmt", ["svg", "png", "html"])
async def test_generate_matrix(sample_matrix_config, fmt):
    from usecvislib_mcp.tools.matrix import generate_matrix

    parsed = json.loads(await generate_matrix(sample_matrix_config, format=fmt))
    assert "error" not in parsed, parsed
    path = Path(parsed["output_path"])
    assert path.stat().st_size > 0
    if fmt == "svg":
        svg = path.read_text(encoding="utf-8")
        assert "usv-cell" in svg and 'data-record="bin-1"' in svg


@pytest.mark.asyncio
async def test_generate_matrix_rejects_dot(sample_matrix_config):
    from usecvislib_mcp.tools.matrix import generate_matrix

    parsed = json.loads(await generate_matrix(sample_matrix_config, format="dot"))
    assert parsed["error"] == "ValueError"


@pytest.mark.asyncio
async def test_validate_matrix(sample_matrix_config):
    from usecvislib_mcp.tools.matrix import validate_matrix

    assert json.loads(await validate_matrix(sample_matrix_config))["valid"] is True
    bad = {"matrix": {"name": "x"}, "rows": [{"id": "a", "cells": {"c": "sideways"}}]}
    parsed = json.loads(await validate_matrix(bad))
    assert parsed["valid"] is False and "sideways" in parsed["errors"][0]


@pytest.mark.asyncio
async def test_get_matrix_stats(sample_matrix_config):
    from usecvislib_mcp.tools.matrix import get_matrix_stats

    stats = json.loads(await get_matrix_stats(sample_matrix_config))
    assert (stats["rows"], stats["columns"], stats["worst_state"]) == (2, 3, "absent")
    assert stats["weakest_columns"] == [{"column": "nx", "count": 2}]
    assert stats["state_counts"]["na"] == 1  # bin-2 leaves relro out


@pytest.mark.asyncio
async def test_matrix_interactive_model(sample_matrix_config):
    from usecvislib_mcp.tools.interactive import get_interactive_model

    model = json.loads(await get_interactive_model("matrix", sample_matrix_config))
    assert "bin-1__pie" in model["nodes"] and model["views"]["worst_state"] == "absent"


@pytest.mark.asyncio
async def test_matrix_batch(sample_matrix_config):
    from usecvislib_mcp.tools.batch import batch_process

    parsed = json.loads(
        await batch_process("matrix", [sample_matrix_config, sample_matrix_config], format="svg")
    )
    assert "error" not in parsed, parsed
