# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.0] - 2026-12-08

Requires usecvislib 0.7.3 or later for the control flow tools (the other tools still work with 0.7.0).

### Added
- Control flow graphs (84 tools in total): `generate_control_flow` (one function's basic blocks or the call graph; Graphviz or SVG engine; `view`, `function`, `code`, `focus`, `radius`, `group_by`, `collapse`, `max_nodes`; `cf_*` / `sv_*` styles), `validate_control_flow`, `get_control_flow_stats`, `find_control_flow_paths` (block or call-graph paths with `avoid`, at most 50 paths, 1000 nodes and 5 seconds; control-flow reachability, not data flow) and `import_control_flow` (radare2 / rizin JSON output to a config; `functions` filter; `runtime` keeps the C runtime's start-up code). Schema resource `usecvislib://schemas/control-flow` (23 resources) and the `control-flow` styles.
- `control_flow` in `detect_config_type`, `batch_process`, `compare_visualizations`, `compare_series`, `generate_report`, `get_interactive_model` / `generate_html_report` (options `view`, `function`, `code`, `focus`, `radius`) and `render_drift` (`view`, `function`).

## [0.7.0] - 2026-12-02

Requires usecvislib 0.7.0 or later. Trend charts and series comparison.

### Added
- Trend charts (79 tools in total): `generate_trend_chart` (metrics over time across snapshots, one panel per metric on a shared time axis, stacked panels; Matplotlib, png / pdf / svg, `tr_*` styles), `validate_trend_chart`, `get_trend_stats` (per series first, last, min, max and change). Schema resource `usecvislib://schemas/trend` (22 resources) and the `trend` styles.
- `compare_series`: diff an ordered series of versions (2 to 20 configs, e.g. daily snapshots), each step and the net change first → last; `labels` names the versions, `ignore_paths` applies to every step.

### Fixed
- `compare_visualizations` returned the server's temporary file paths as `old_source` / `new_source`; they are now `old_config` / `new_config`.

### Changed
- CI installs usecvislib v0.7.2 (still requires usecvislib >= 0.7.0).

## [0.6.2] - 2026-12-02

Requires usecvislib 0.7.0 or later; CI installs usecvislib v0.7.1.

### Deprecated
- `shine` on `generate_attack_tree`, `generate_attack_graph`, `generate_threat_model`, `generate_privilege_gradient`, `generate_component_diagram`, `generate_dependency_graph` and `generate_maestro_threat_model`: use `render_engine="svg"` instead. It still works and logs a deprecation warning; it will be removed in a later release (usecvislib deprecates the shine pack).

## [0.6.1] - 2026-12-02

Requires usecvislib 0.7.0.

### Fixed
- The server failed to start on the HTTP transports (`streamable-http`, `sse`, the docker-compose default) with `AttributeError: 'FastMCP' object has no attribute '_app'`. The middleware that records the client address for rate limiting now goes on the app FastMCP builds for the transport. Tests build the server in HTTP mode and check that a tool called over HTTP sees the caller's address.

## [0.6.0] - 2026-12-02

Requires usecvislib 0.7.0. Also ships the 0.5.0 changes below (0.5.0 was not released on its own).

### Added
- `get_interactive_model` (66 tools in total): the interactive model of an SVG-engine picture as JSON, for any of the ten SVG-engine modules. Nodes, edges and groups exactly as drawn, with each module's details (threats, mitigations, CVEs, incidents...), filter facets and views (attack paths and critical nodes, STRIDE, coverage, impact, inversions, cycles, cross-layer chains, response metrics). Options: `style`, `details` (`full` / `minimal`), and the module's drawing options (`mode`, `group_by`, `collapse`, `max_nodes`, `keep`, `keep_ids`).
- `format="html"` on the ten SVG-engine `generate_*` tools (with `render_engine="svg"`): the interactive page, one offline HTML file. New `details` parameter (`full` / `minimal`) for it.

- Engagement and report tools (75 tools in total): `generate_engagement` builds the pictures of one assessment from inline configs and links what they share (CVE, CWE, ATT&CK, ATLAS ids, same-named elements; `link_labels`, `ignore_labels`), as one offline HTML page with a tab per picture or as JSON; `validate_engagement` checks the pictures and their configs. `generate_html_report` writes a picture as a report: the interactive page with the module's findings tables, `title`, `classification`, `footer`, `redact`, `findings` and a `logo` given as a data URI (file paths are refused, so a client cannot make the server read local files).
- Matrix / scorecard tools: `generate_matrix`, `validate_matrix`, `get_matrix_stats`. Rows by columns, each cell in a named state (default: present, partial, absent, unknown, n/a), with tooltips and your own `data-*` attributes on rows and cells. SVG engine only; formats png, pdf, svg and html. `batch_process` takes `module_type="matrix"`.
- Section map tools: `generate_section_map`, `validate_section_map`, `get_section_map_stats`. A binary's sections and segments with the entropy the caller measured (bars by entropy band, small-sample and too-small marks, a verdict line). SVG engine only.
- `get_interactive_model` covers `matrix` and `section_map`, and takes the timeline's `axis` / `time_format` options.
- `detect_config_type`, `generate_report` and `compare_visualizations` know `matrix`.
- `generate_incident_timeline`: `axis` (`time`, `relative`, `ordinal`) and `time_format` (`clock`, `relative`, `none` or a strftime pattern), for runs that last milliseconds to minutes.
- Schema resources `usecvislib://schemas/matrix` and `usecvislib://schemas/section-map` (21 resources); the kill chain schema documents `killchain.legend`, the timeline schema `axis`, `time_format` and event `attrs`; styles for `matrix` and `section-map`.

### Changed
- Requires usecvislib >= 0.7.0; CI installs usecvislib v0.7.0.

## [0.5.0] - Not released separately (shipped in 0.6.0)

Requires usecvislib 0.6.1.

### Added
- 16 tools for the usecvislib 0.5/0.6 features (65 tools in total):
  - Kill chain / MITRE ATT&CK: `generate_kill_chain`, `validate_kill_chain`, `get_kill_chain_stats`, `analyze_kill_chain_coverage`
  - Incident timeline: `generate_incident_timeline` (swimlane, gantt, vertical, compact), `validate_incident_timeline`, `get_incident_timeline_stats`
  - Vulnerability dependency tree: `generate_vuln_tree` (tree, vulnerable_only, critical_path), `validate_vuln_tree`, `get_vuln_tree_stats`
  - MAESTRO agentic-AI threat model: `generate_maestro_threat_model` (layered, graph, heatmap), `validate_maestro_threat_model`, `get_maestro_stats`, `export_maestro` (to STRIDE, attack graph or privilege gradient)
  - Binary analysis: `analyze_binary_digraph` (byte-pair plot)
  - Drift picture: `render_drift` draws the changes between two versions of an attack graph or privilege gradient (added, removed, modified; for privilege gradients also new, fixed and changed inversions) and returns the change summary and, for privilege gradients, the `inversions` (`new` / `fixed` / `changed`). Options: `format` (png, pdf, svg), `render_engine`, `style`, `show_unchanged`, `ignore_paths`, `diff_colors`, and the grouping options below.
- Grouping and collapse: `group_by`, `collapse` (`"all"`, `"auto"`, `"none"` or group ids) and `max_nodes` on `generate_attack_graph` and `generate_privilege_gradient`; `keep` (`"inversions"`) and `keep_ids` on `generate_privilege_gradient` keep chosen components drawn next to their collapsed group. `get_attack_graph_stats` and `get_privilege_gradient_stats` take `group_by` and return per-group counts.
- `render_engine` on `generate_privilege_gradient` (usecvislib's SVG engine now paints privilege gradients, with `sv_*` presets).
- `render_engine` on `batch_process`.
- Schema resources: attack-graph grouping (`graph.group_by` / `collapse` / `max_nodes`, host `group`), `sources` / `source_count` ("confirmed by N sources"), `inferred` / `confidence` on exploits and network edges; privilege-gradient grouping and keep options, component `group`, influence `type`, style presets and SVG engine; kill-chain `atlas` framework and inferred techniques; timeline `technique_inferred` / `technique_confidence`. The `create_kill_chain` prompt and the kill-chain tool describe ATLAS and inferred techniques.
- `style` parameter (bv_* presets) on the binary analysis tools.
- `render_engine` parameter (`graphviz` or `svg`) on the generate tools whose modules support usecvislib's SVG engine; the tool's default Graphviz style switches to `sv_default` automatically.
- `shine` parameter to post-process Graphviz SVG output.
- Schema resources for the four new modules (19 resources) and their style presets in the styles resources.
- Prompts: `create_kill_chain`, `create_incident_timeline`, `analyze_supply_chain`, `create_maestro_threat_model` (10 prompts).
- Server instructions and README point to the rendered gallery: https://vulnex.github.io/usecvislib-gallery/
- Tests for every new tool, the engine options, and every bundled template of the new modules.

### Changed
- Requires `usecvislib>=0.6.1` (0.6.0 installed with pip lacked its shape gallery).

### Fixed
- Privilege gradient schema resource and the `create_privilege_gradient` prompt documented the zone trust level as `level`; usecvislib reads `trust_level`, so configs written from them had every zone at trust 0 and no inversion was ever detected. They now say `trust_level`.
- `generate_custom_diagram` failed on every call: it passed `styleid` to `BuildCustomDiagram()`, which takes no style. The style is now applied through the diagram settings.
- Component diagram and dependency graph schema resources documented an outdated config format (`diagram`/`graph` sections, dicts of layers and components). They now match what usecvislib reads (`title`, a list of layers with nested components, a list of modules), so configs written from the schema render.
- Component diagram and dependency graph tools defaulted to style IDs that do not exist (`comp_default`, `dep_default`); they now default to `cd_default` and `dg_default`.
- `batch_process` advertised `privilege_gradient`, `component_diagram` and `dependency_graph`, which the usecvislib batch processor rejected. With the extended batch processor in usecvislib it now handles those plus `kill_chain`, `incident_timeline`, `vuln_tree` and `maestro`.
- Component diagram schema: lists the valid component types and the `bidirectional` connection style.
- `detect_config_type` used its own outdated rules: it recognised none of the newer modules and expected the old component/dependency formats. It now uses usecvislib's config detection and reports kill_chain, incident_timeline, vuln_tree, maestro, access_graph and mermaid too.
- `convert_to_mermaid` passed its `viz_type` hint to usecvislib as the Mermaid diagram type. The hint is now checked against the detected type (a mismatch returns an error), the response includes the detected `viz_type`, and the docs list every type the converter supports.
- Binary analysis tools reported an output path that was never written (`size_bytes: 0`; "Output file not found" in base64 mode): usecvislib names its files `<base>_<chart>.<format>`. Each chart is now written to the reported path, and `analyze_binary_all` returns one entry per chart (`{"charts": [...]}`, five charts).
- `generate_report` and `compare_visualizations` accept `kill_chain`, `incident_timeline`, `vuln_tree` and `maestro` (with the matching usecvislib fixes, reports list only the files they wrote).

## [0.4.0] - 2026-03-01

### Added
- HTTP transport with Uvicorn for remote deployments
- SHA-256 API key authentication for HTTP transport
- Per-tool rate limiting with sliding 60-second window
- Docker support with `Dockerfile` and `Dockerfile.test`
- `.mcp.json` auto-discovery configuration
- Agent setup guides for Claude, Cursor, Windsurf, OpenClaw, and OpenAI
- VULNEX comment headers to all Python source files

### Changed
- Bumped version to 0.4.0 with production hardening
- Improved README with Docker setup, companion skill, and agent setup sections

### Fixed
- Critical broken tools repaired for release readiness
- Image output for PNG/SVG in MCP tools
- `.mcp.json` added to `.gitignore` to prevent leaking credentials

### Security
- Fixed critical finding C3 (input validation)
- Fixed high findings H9, H10
- Fixed medium findings M9, M11-M15

## [0.2.0] - 2026-02-22

### Added
- 26 new tools for Phase 2 bringing total to 40 tools, 15 resources, 6 prompts
- Binary analysis tools (entropy, distribution, heatmap, stats)
- Cloud diagram tools with multi-provider icon support
- Privilege gradient visualization and inversion detection
- Custom diagram support with schema-driven rendering
- Component diagram generation for layered architectures
- Dependency graph visualization with circular dependency detection
- Pattern B helpers (`load_from_string`) for JSON-based tool input
- Batch processing, data export, report generation, and CVSS calculator
- Mermaid diagram rendering and config-to-Mermaid conversion
- Visualization comparison (diff) tool

## [0.1.0] - 2026-02-22

### Added
- Initial MCP server wrapping USecVisLib
- 14 tools: attack tree, attack graph, and threat model generation
- Validation, statistics, and analysis tools for each visualization type
- Attack path finding and critical node analysis for attack graphs
- STRIDE threat analysis for threat models
- 9 resources exposing library documentation and schema information
- 3 prompt templates for guided visualization creation
- Stdio transport support
- Automated output mode detection (file path vs base64)
- Full test suite with pytest-asyncio

[0.4.0]: https://github.com/vulnex/usecvislib-mcp/compare/v0.2.0...v0.4.0
[0.2.0]: https://github.com/vulnex/usecvislib-mcp/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/vulnex/usecvislib-mcp/releases/tag/v0.1.0
