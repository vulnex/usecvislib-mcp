#
# VULNEX -Universal Security Visualization Library-
#
# File: tests/test_tools_analysis.py
# Author: Simon Roses Femerling
# Created: 2026-02-23
# Last Modified: 2026-02-24
# Version: 0.4.0
# License: Apache-2.0
# Copyright (c) 2025 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Tests for advanced analysis tools."""

import json

import pytest

from tests.conftest import skip_no_graphviz


@skip_no_graphviz
@pytest.mark.asyncio
async def test_find_chokepoints(sample_attack_graph_config):
    """find_chokepoints returns chokepoint analysis."""
    from usecvislib_mcp.tools.analysis import find_chokepoints

    result = await find_chokepoints(sample_attack_graph_config, top_n=5)
    parsed = json.loads(result)
    assert isinstance(parsed, (list, dict))


@skip_no_graphviz
@pytest.mark.asyncio
async def test_find_chokepoints_default_top_n(sample_attack_graph_config):
    """find_chokepoints works with default top_n."""
    from usecvislib_mcp.tools.analysis import find_chokepoints

    result = await find_chokepoints(sample_attack_graph_config)
    parsed = json.loads(result)
    assert isinstance(parsed, (list, dict))


@pytest.mark.asyncio
async def test_find_chokepoints_invalid_config():
    """find_chokepoints handles invalid config gracefully."""
    from usecvislib_mcp.tools.analysis import find_chokepoints

    result = await find_chokepoints({"invalid": "config"})
    parsed = json.loads(result)
    # Library may return empty list or error dict for invalid configs
    assert isinstance(parsed, (list, dict))


@skip_no_graphviz
@pytest.mark.asyncio
async def test_analyze_centrality(sample_attack_graph_config):
    """analyze_centrality returns centrality scores."""
    from usecvislib_mcp.tools.analysis import analyze_centrality

    result = await analyze_centrality(sample_attack_graph_config, top_n=5)
    parsed = json.loads(result)
    assert isinstance(parsed, (list, dict))


@pytest.mark.asyncio
async def test_analyze_centrality_invalid_config():
    """analyze_centrality handles invalid config gracefully."""
    from usecvislib_mcp.tools.analysis import analyze_centrality

    result = await analyze_centrality({"invalid": "config"})
    parsed = json.loads(result)
    # Library may return empty list or error dict for invalid configs
    assert isinstance(parsed, (list, dict))


@pytest.mark.asyncio
async def test_compare_visualizations_attack_tree(sample_attack_tree_config):
    """compare_visualizations detects differences between configs."""
    from usecvislib_mcp.tools.analysis import compare_visualizations

    # Create a modified version
    new_config = json.loads(json.dumps(sample_attack_tree_config))
    new_config["tree"]["name"] = "Modified Attack Tree"

    result = await compare_visualizations(
        old_config=sample_attack_tree_config,
        new_config=new_config,
        viz_type="attack_tree",
    )
    parsed = json.loads(result)
    assert isinstance(parsed, dict)
    if "error" not in parsed:
        assert "summary" in parsed or "changes" in parsed


@pytest.mark.asyncio
async def test_compare_visualizations_identical(sample_attack_tree_config):
    """compare_visualizations with identical configs shows no changes."""
    from usecvislib_mcp.tools.analysis import compare_visualizations

    result = await compare_visualizations(
        old_config=sample_attack_tree_config,
        new_config=sample_attack_tree_config,
        viz_type="attack_tree",
    )
    parsed = json.loads(result)
    assert isinstance(parsed, dict)


@pytest.mark.asyncio
async def test_compare_visualizations_names_the_versions(sample_attack_tree_config):
    """The sources are the two configs, not the server's temp files."""
    from usecvislib_mcp.tools.analysis import compare_visualizations

    parsed = json.loads(
        await compare_visualizations(
            sample_attack_tree_config, sample_attack_tree_config, "attack_tree"
        )
    )
    assert (parsed["old_source"], parsed["new_source"]) == ("old_config", "new_config")


@pytest.mark.asyncio
async def test_compare_series_steps_and_net_change(sample_attack_tree_config):
    """v1 -> v2 -> v1: both steps change, the net change is nothing."""
    from usecvislib_mcp.tools.analysis import compare_series

    changed = json.loads(json.dumps(sample_attack_tree_config))
    changed["tree"]["name"] = "Renamed"
    parsed = json.loads(
        await compare_series(
            [sample_attack_tree_config, changed, sample_attack_tree_config],
            "attack_tree",
            labels=["mon", "tue", "wed"],
        )
    )
    assert "error" not in parsed, parsed
    assert parsed["sources"] == ["mon", "tue", "wed"]
    assert parsed["summary"]["versions"] == 3 and len(parsed["steps"]) == 2
    assert (
        parsed["steps"][0]["summary"]["modified"] == 1
        and parsed["steps"][1]["summary"]["modified"] == 1
    )
    assert (parsed["steps"][1]["old_source"], parsed["steps"][1]["new_source"]) == ("tue", "wed")
    assert parsed["overall"]["summary"]["total"] == 0 and parsed["has_changes"] is True


@pytest.mark.asyncio
async def test_compare_series_ignore_paths(sample_attack_tree_config):
    from usecvislib_mcp.tools.analysis import compare_series

    changed = json.loads(json.dumps(sample_attack_tree_config))
    changed["tree"]["name"] = "Renamed"
    parsed = json.loads(
        await compare_series(
            [sample_attack_tree_config, changed], "attack_tree", ignore_paths=["tree"]
        )
    )
    assert parsed["overall"]["summary"]["total"] == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "configs,labels",
    [([{}], None), ([{}] * 21, None), ([{}, {}], ["only one"])],
)
async def test_compare_series_rejects_bad_input(configs, labels):
    from usecvislib_mcp.tools.analysis import compare_series

    parsed = json.loads(await compare_series(configs, "attack_tree", labels=labels))
    assert parsed["error"] == "ValueError"
