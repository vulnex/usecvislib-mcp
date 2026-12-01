#
# VULNEX -Universal Security Visualization Library-
#
# File: tests/test_tools_engagement.py
# Author: Simon Roses Femerling
# Created: 2026-12-01
# Last Modified: 2026-12-01
# Version: 0.6.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Tests for the engagement tools and the HTML report tool."""

import base64
import json
from pathlib import Path

import pytest

from tests.conftest import skip_no_kill_chain, skip_no_matrix

pytestmark = [skip_no_kill_chain, skip_no_matrix]

PNG_1X1 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGNgYGD4DwABBAEAwS2OUAAAAABJRU5ErkJggg=="
)


@pytest.fixture
def pictures(sample_kill_chain_config, sample_matrix_config):
    return [
        {
            "id": "chain",
            "module": "kill_chain",
            "config": sample_kill_chain_config,
            "title": "Chain",
        },
        {"id": "scorecard", "module": "matrix", "config": sample_matrix_config, "style": "sv_dark"},
    ]


@pytest.mark.asyncio
async def test_generate_engagement_html(pictures):
    from usecvislib_mcp.tools.engagement import generate_engagement

    parsed = json.loads(await generate_engagement("Assessment", pictures))
    assert "error" not in parsed, parsed
    page = Path(parsed["output_path"]).read_text(encoding="utf-8")
    assert page.startswith("<!DOCTYPE html>") and "Content-Security-Policy" in page
    assert "Chain" in page and "usv-cell" in page


@pytest.mark.asyncio
async def test_generate_engagement_json(pictures):
    from usecvislib_mcp.tools.engagement import generate_engagement

    parsed = json.loads(await generate_engagement("Assessment", pictures, format="json"))
    built = json.loads(Path(parsed["output_path"]).read_text(encoding="utf-8"))
    assert [p["id"] for p in built["pictures"]] == ["chain", "scorecard"]
    assert built["pictures"][1]["model"]["module"] == "matrix"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("change", "needle"),
    [
        ({"id": "../x"}, "needs an id"),
        ({"module": "binary"}, "unknown module"),
        ({"config": "chain.toml"}, "configuration as an object"),
        ({"options": {"mode": "gantt"}}, "does not take"),
        ({"extra": 1}, "unknown key"),
    ],
)
async def test_validate_engagement_reports_problems(pictures, change, needle):
    from usecvislib_mcp.tools.engagement import validate_engagement

    bad = [{**pictures[0], **change}, pictures[1]]
    parsed = json.loads(await validate_engagement("Assessment", bad))
    text = json.dumps(parsed)
    assert needle in text, parsed


@pytest.mark.asyncio
async def test_validate_engagement_ok(pictures):
    from usecvislib_mcp.tools.engagement import validate_engagement

    assert json.loads(await validate_engagement("Assessment", pictures)) == {
        "valid": True,
        "errors": [],
    }


@pytest.mark.asyncio
async def test_generate_engagement_rejects_bad_format(pictures):
    from usecvislib_mcp.tools.engagement import generate_engagement

    parsed = json.loads(await generate_engagement("Assessment", pictures, format="png"))
    assert parsed["error"] == "ValueError"


@pytest.mark.asyncio
async def test_generate_html_report(sample_matrix_config):
    from usecvislib_mcp.tools.interactive import generate_html_report

    logo = "data:image/png;base64," + base64.b64encode(PNG_1X1).decode("ascii")
    parsed = json.loads(
        await generate_html_report(
            "matrix",
            sample_matrix_config,
            title="Scorecard review",
            classification="CONFIDENTIAL",
            footer="Q4",
            logo=logo,
        )
    )
    assert "error" not in parsed, parsed
    page = Path(parsed["output_path"]).read_text(encoding="utf-8")
    for text in ("Scorecard review", "CONFIDENTIAL", "Q4", "Findings", "Cells absent"):
        assert text in page, text


@pytest.mark.asyncio
async def test_generate_html_report_redacts_and_drops_findings(sample_kill_chain_config):
    from usecvislib_mcp.tools.interactive import generate_html_report

    parsed = json.loads(
        await generate_html_report(
            "kill_chain", sample_kill_chain_config, redact=["Phase"], findings=False
        )
    )
    page = Path(parsed["output_path"]).read_text(encoding="utf-8")
    assert '"Phase"' not in page and 'id="findings"' not in page


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kwargs",
    [
        {"logo": "/etc/passwd"},
        {"logo": "data:text/plain;base64,aGk="},
        {"redact": ["x"] * 51},
        {"title": "x" * 501},
        {"options": {"spin": 1}},
    ],
)
async def test_generate_html_report_rejects(sample_matrix_config, kwargs):
    from usecvislib_mcp.tools.interactive import generate_html_report

    parsed = json.loads(await generate_html_report("matrix", sample_matrix_config, **kwargs))
    assert parsed["error"] == "ValueError", parsed


@pytest.mark.asyncio
async def test_generate_html_report_section_map(sample_section_map_config):
    from usecvislib_mcp.tools.interactive import generate_html_report

    parsed = json.loads(await generate_html_report("section_map", sample_section_map_config))
    page = Path(parsed["output_path"]).read_text(encoding="utf-8")
    assert "Regions in the top entropy band" in page
