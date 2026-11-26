#
# VULNEX -Universal Security Visualization Library-
#
# File: tests/test_tools_interactive.py
# Author: Simon Roses Femerling
# Created: 2026-11-26
# Last Modified: 2026-11-26
# Version: 0.6.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""get_interactive_model and format='html' (usecvislib 0.7.0 interactive visualizations)."""

import json
import re
from pathlib import Path

import pytest

from tests.conftest import skip_no_graphviz


@pytest.mark.asyncio
async def test_interactive_model_attack_tree(sample_attack_tree_config):
    from usecvislib_mcp.tools.interactive import get_interactive_model

    model = json.loads(await get_interactive_model("attack_tree", sample_attack_tree_config))
    assert model["version"] == 1 and model["module"] == "attacktrees"
    assert model["nodes"] and all("label" in n and "kind" in n for n in model["nodes"].values())
    assert all(e["from"] in model["nodes"] and e["to"] in model["nodes"] for e in model["edges"])


@pytest.mark.asyncio
async def test_interactive_model_minimal(sample_attack_tree_config):
    from usecvislib_mcp.tools.interactive import get_interactive_model

    model = json.loads(
        await get_interactive_model("attack_tree", sample_attack_tree_config, details="minimal")
    )
    assert "metadata" not in model
    assert not any({"description", "fields", "lists"} & set(n) for n in model["nodes"].values())


@skip_no_graphviz
@pytest.mark.asyncio
async def test_interactive_model_views_and_options(sample_attack_graph_config):
    from usecvislib_mcp.tools.interactive import get_interactive_model

    model = json.loads(
        await get_interactive_model(
            "attack_graph", sample_attack_graph_config, options={"group_by": "zone"}
        )
    )
    assert "critical" in model["views"]
    assert model["groups"]  # zones drawn as groups


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kwargs,message",
    [
        ({"module": "binary"}, "Invalid module"),
        ({"details": "everything"}, "Invalid details"),
        ({"options": {"colour": "red"}}, "Unknown option"),
    ],
)
async def test_interactive_model_rejects(sample_attack_tree_config, kwargs, message):
    from usecvislib_mcp.tools.interactive import get_interactive_model

    args = {"module": "attack_tree", "config": sample_attack_tree_config, **kwargs}
    result = json.loads(await get_interactive_model(**args))
    assert message in result["message"]


@pytest.mark.asyncio
async def test_generate_html_page(sample_attack_tree_config):
    from usecvislib_mcp.tools.attack_trees import generate_attack_tree

    result = json.loads(
        await generate_attack_tree(
            sample_attack_tree_config, format="html", render_engine="svg", details="minimal"
        )
    )
    assert "error" not in result, result
    page = Path(result["output_path"]).read_text(encoding="utf-8")
    assert page.startswith("<!DOCTYPE html>") and "Content-Security-Policy" in page
    model = json.loads(re.search(r'id="usv-model">(.*?)</script>', page, re.S).group(1))
    assert not any("fields" in n for n in model["nodes"].values())


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kwargs,message",
    [
        ({"format": "html"}, "render_engine='svg'"),
        ({"format": "html", "render_engine": "svg", "details": "lots"}, "Invalid details"),
    ],
)
async def test_generate_html_rejects(sample_attack_tree_config, kwargs, message):
    from usecvislib_mcp.tools.attack_trees import generate_attack_tree

    result = json.loads(await generate_attack_tree(sample_attack_tree_config, **kwargs))
    assert message in result["message"]
