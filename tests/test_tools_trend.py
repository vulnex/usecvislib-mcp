#
# VULNEX -Universal Security Visualization Library-
#
# File: tests/test_tools_trend.py
# Author: Simon Roses Femerling
# Created: 2026-12-02
# Last Modified: 2026-12-02
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Tests for trend chart tools."""

import json
from pathlib import Path

import pytest

TREND = {
    "trend": {"name": "Engagement metrics"},
    "panels": {"Vulnerabilities": {"stacked": True, "unit": "findings"}},
    "series": [
        {
            "name": "Hosts",
            "unit": "hosts",
            "points": [
                {"t": "2026-10-01T09:00:00Z", "value": 10},
                {"t": "2026-10-02T09:00:00Z", "value": 15},
            ],
        },
        {
            "name": "Critical",
            "panel": "Vulnerabilities",
            "severity": "critical",
            "points": [
                {"t": "2026-10-01T09:00:00Z", "value": 1},
                {"t": "2026-10-02T09:00:00Z", "value": 2},
            ],
        },
    ],
    "rows": [
        {"t": "2026-10-01T09:00:00Z", "metric": "Exploitable paths", "value": 3},
        {"t": "2026-10-02T09:00:00Z", "metric": "Exploitable paths", "value": 1},
    ],
}


@pytest.mark.asyncio
@pytest.mark.parametrize("fmt", ["png", "svg", "pdf"])
async def test_generate_trend_chart(fmt):
    from usecvislib_mcp.tools.trend import generate_trend_chart

    parsed = json.loads(await generate_trend_chart(TREND, format=fmt, style="tr_dark"))
    assert "error" not in parsed, parsed
    assert Path(parsed["output_path"]).stat().st_size > 0


@pytest.mark.asyncio
@pytest.mark.parametrize("fmt", ["dot", "html"])
async def test_generate_trend_chart_rejects_other_formats(fmt):
    from usecvislib_mcp.tools.trend import generate_trend_chart

    parsed = json.loads(await generate_trend_chart(TREND, format=fmt))
    assert parsed["error"] == "ValueError"


@pytest.mark.asyncio
async def test_validate_trend_chart():
    from usecvislib_mcp.tools.trend import validate_trend_chart

    assert json.loads(await validate_trend_chart(TREND)) == {"valid": True, "errors": []}
    empty = json.loads(await validate_trend_chart({"trend": {"name": "x"}}))
    assert empty["valid"] is False and "No series defined" in empty["errors"]


@pytest.mark.asyncio
async def test_get_trend_stats():
    from usecvislib_mcp.tools.trend import get_trend_stats

    stats = json.loads(await get_trend_stats(TREND))
    assert stats["total_series"] == 3 and stats["total_points"] == 6
    assert stats["series"]["Hosts"]["change"] == 5
    assert stats["series"]["Exploitable paths"]["change"] == -2
    assert stats["series"]["Critical"]["panel"] == "Vulnerabilities"
