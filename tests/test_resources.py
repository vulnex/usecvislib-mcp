#
# VULNEX -Universal Security Visualization Library-
#
# File: tests/test_resources.py
# Author: Simon Roses Femerling
# Created: 2026-02-23
# Last Modified: 2026-02-24
# Version: 0.4.0
# License: Apache-2.0
# Copyright (c) 2025 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Tests for MCP resources."""

import json

import pytest

from usecvislib_mcp.config import resolve_templates_dir

_has_templates = resolve_templates_dir().is_dir()
skip_no_templates = pytest.mark.skipif(
    not _has_templates, reason="Templates directory not available"
)


@skip_no_templates
def test_list_template_categories():
    """Template categories resource returns valid JSON."""
    from usecvislib_mcp.resources.templates import list_template_categories

    result = json.loads(list_template_categories())
    assert "categories" in result
    assert isinstance(result["categories"], list)
    assert len(result["categories"]) > 0

    # Each category has name and template_count
    for cat in result["categories"]:
        assert "name" in cat
        assert "template_count" in cat


@skip_no_templates
def test_list_templates_in_category():
    """Template listing returns templates for a known category."""
    from usecvislib_mcp.resources.templates import list_templates

    result = json.loads(list_templates("attack-trees"))
    assert result["category"] == "attack-trees"
    assert "templates" in result
    assert len(result["templates"]) > 0


@skip_no_templates
def test_get_template_content():
    """Getting a specific template returns its content."""
    from usecvislib_mcp.resources.templates import get_template

    result = json.loads(get_template("attack-trees", "web_application_attack"))
    assert result["category"] == "attack-trees"
    assert result["name"] == "web_application_attack"
    assert "content" in result
    assert len(result["content"]) > 0


def test_get_nonexistent_template():
    """Getting a missing template returns error."""
    from usecvislib_mcp.resources.templates import get_template

    result = json.loads(get_template("attack-trees", "nonexistent"))
    assert "error" in result


def test_list_all_styles():
    """Style listing returns all visualization types."""
    from usecvislib_mcp.resources.styles import list_all_styles

    result = json.loads(list_all_styles())
    assert isinstance(result, dict)
    assert len(result) > 0
    # Should have attack-trees at minimum
    assert "attack-trees" in result
    assert len(result["attack-trees"]) > 0


def test_list_styles_for_type():
    """Style listing for a specific type returns style IDs."""
    from usecvislib_mcp.resources.styles import list_styles_for_type

    result = json.loads(list_styles_for_type("attack-trees"))
    assert result["visualization_type"] == "attack-trees"
    assert "styles" in result
    assert "at_default" in result["styles"]


def test_list_styles_unknown_type():
    """Unknown viz type returns error with available types."""
    from usecvislib_mcp.resources.styles import list_styles_for_type

    result = json.loads(list_styles_for_type("nonexistent"))
    assert "error" in result
    assert "available_types" in result


def test_attack_tree_schema():
    """Attack tree schema resource returns valid JSON."""
    from usecvislib_mcp.resources.schemas import get_attack_tree_schema

    result = json.loads(get_attack_tree_schema())
    assert "description" in result
    assert "sections" in result
    assert "tree" in result["sections"]
    assert "nodes" in result["sections"]
    assert "edges" in result["sections"]


def test_attack_graph_schema():
    """Attack graph schema resource returns valid JSON."""
    from usecvislib_mcp.resources.schemas import get_attack_graph_schema

    result = json.loads(get_attack_graph_schema())
    assert "description" in result
    assert "sections" in result
    assert "hosts" in result["sections"]
    assert "vulnerabilities" in result["sections"]


def test_threat_model_schema():
    """Threat model schema resource returns valid JSON."""
    from usecvislib_mcp.resources.schemas import get_threat_model_schema

    result = json.loads(get_threat_model_schema())
    assert "description" in result
    assert "sections" in result
    assert "processes" in result["sections"]
    assert "dataflows" in result["sections"]


def test_mermaid_schema():
    """Mermaid schema resource returns valid JSON."""
    from usecvislib_mcp.resources.schemas import get_mermaid_schema

    result = json.loads(get_mermaid_schema())
    assert "parameters" in result
    assert "source" in result["parameters"]
    assert "supported_diagram_types" in result


def test_binary_analysis_schema():
    """Binary analysis schema resource returns valid JSON."""
    from usecvislib_mcp.resources.schemas import get_binary_analysis_schema

    result = json.loads(get_binary_analysis_schema())
    assert "description" in result
    assert "parameters" in result
    assert "file_path" in result["parameters"]
    assert "visualization_types" in result


def test_cloud_diagram_schema():
    """Cloud diagram schema resource returns valid JSON."""
    from usecvislib_mcp.resources.schemas import get_cloud_diagram_schema

    result = json.loads(get_cloud_diagram_schema())
    assert "description" in result
    assert "sections" in result
    assert "nodes" in result["sections"]
    assert "edges" in result["sections"]


def test_privilege_gradient_schema():
    """Privilege gradient schema resource returns valid JSON."""
    from usecvislib_mcp.resources.schemas import get_privilege_gradient_schema

    result = json.loads(get_privilege_gradient_schema())
    assert "description" in result
    assert "sections" in result
    assert "zones" in result["sections"]
    assert "components" in result["sections"]
    assert "influences" in result["sections"]


def test_custom_diagram_schema():
    """Custom diagram schema resource returns valid JSON."""
    from usecvislib_mcp.resources.schemas import get_custom_diagram_schema

    result = json.loads(get_custom_diagram_schema())
    assert "description" in result
    assert "sections" in result
    assert "nodes" in result["sections"]
    assert "edges" in result["sections"]


def test_component_diagram_schema():
    """Component diagram schema resource returns valid JSON."""
    from usecvislib_mcp.resources.schemas import get_component_diagram_schema

    result = json.loads(get_component_diagram_schema())
    assert "description" in result
    assert "sections" in result
    assert "title" in result["sections"]
    assert "connections" in result["sections"]
    # Components are nested in their layer, as the library reads them
    assert "components" in result["sections"]["layers"]["fields"]


def test_dependency_graph_schema():
    """Dependency graph schema resource returns valid JSON."""
    from usecvislib_mcp.resources.schemas import get_dependency_graph_schema

    result = json.loads(get_dependency_graph_schema())
    assert "description" in result
    assert "sections" in result
    assert "modules" in result["sections"]
    assert "dependencies" in result["sections"]


@pytest.mark.parametrize(
    "getter,sections",
    [
        ("get_kill_chain_schema", {"killchain", "techniques", "incidents"}),
        ("get_incident_timeline_schema", {"incident", "events", "phases"}),
        ("get_vuln_tree_schema", {"vulntree", "dependencies"}),
        (
            "get_maestro_schema",
            {"meta", "architecture", "agents", "assets", "threats", "mitigations"},
        ),
    ],
)
def test_new_module_schemas(getter, sections):
    """Kill chain, timeline, vuln tree and MAESTRO schema resources return valid JSON."""
    from usecvislib_mcp.resources import schemas

    result = json.loads(getattr(schemas, getter)())
    assert "description" in result
    assert sections <= set(result["sections"])
    assert "usecvislib-gallery" in result["render_engine"]


def test_maestro_schema_layers_match_catalog():
    """The documented layer IDs are the ones the MAESTRO catalog uses."""
    from usecvislib_mcp.config import resolve_models_dir
    from usecvislib_mcp.resources.schemas import MAESTRO_SCHEMA

    catalog = json.loads(
        (resolve_models_dir() / "maestro_catalog.json").read_text(encoding="utf-8")
    )
    assert MAESTRO_SCHEMA["layers"] == list(catalog["layers"])


@pytest.mark.parametrize(
    "viz_type,preset",
    [
        ("kill-chain", "kc_default"),
        ("incident-timeline", "tl_default"),
        ("vuln-tree", "vt_default"),
        ("maestro", "ma_default"),
    ],
)
def test_new_module_styles(viz_type, preset):
    """Style presets for the new modules are listed, including the sv_* SVG-engine presets."""
    from usecvislib_mcp.resources.styles import list_styles_for_type

    styles = json.loads(list_styles_for_type(viz_type))["styles"]
    assert preset in styles
    assert "sv_default" in styles


def test_trend_schema_and_styles():
    from usecvislib_mcp.resources.schemas import get_trend_schema
    from usecvislib_mcp.resources.styles import list_styles_for_type

    schema = json.loads(get_trend_schema())
    assert {"trend", "series", "rows", "panels"} <= set(schema["sections"])
    assert "tr_default" in schema["styles"]
    assert "tr_dark" in list_styles_for_type("trend")
