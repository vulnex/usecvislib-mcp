#
# VULNEX -Universal Security Visualization Library-
#
# File: resources/schemas.py
# Author: Simon Roses Femerling
# Created: 2026-02-23
# Last Modified: 2026-02-24
# Version: 0.4.0
# License: Apache-2.0
# Copyright (c) 2025 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""MCP resources providing configuration schema documentation."""

import json

from ..server import mcp

ATTACK_TREE_SCHEMA = {
    "description": "Configuration schema for attack tree visualizations",
    "format": "TOML, JSON, or YAML",
    "sections": {
        "tree": {
            "description": "Tree metadata and settings",
            "fields": {
                "name": {
                    "type": "string",
                    "required": True,
                    "description": "Name of the attack tree",
                },
                "root": {"type": "string", "required": True, "description": "ID of the root node"},
                "description": {"type": "string", "required": False},
                "params": {
                    "type": "object",
                    "fields": {
                        "rankdir": {
                            "type": "string",
                            "default": "TB",
                            "values": ["TB", "BT", "LR", "RL"],
                        },
                    },
                },
            },
        },
        "nodes": {
            "description": "Node definitions keyed by node ID",
            "value_fields": {
                "style": {"type": "string", "default": "filled"},
                "fillcolor": {"type": "string", "description": "Node background color"},
                "fontcolor": {"type": "string", "default": "white"},
                "shape": {
                    "type": "string",
                    "default": "rectangle",
                    "values": ["rectangle", "oval", "diamond", "box"],
                },
                "cvss": {"type": "float", "description": "CVSS numeric score (0.0-10.0)"},
                "cvss_vector": {"type": "string", "description": "CVSS 3.1 vector string"},
            },
        },
        "edges": {
            "description": "Edge definitions keyed by parent node ID",
            "value_type": "list of objects",
            "item_fields": {
                "to": {"type": "string", "required": True, "description": "Target node ID"},
                "label": {"type": "string", "description": "Edge label (e.g. AND, OR)"},
            },
        },
    },
    "example": {
        "tree": {"name": "Web Attack", "root": "Compromise Server", "params": {"rankdir": "TB"}},
        "nodes": {
            "Compromise Server": {"style": "filled", "fillcolor": "#e74c3c", "shape": "oval"},
            "SQL Injection": {"style": "filled", "cvss": 9.8},
            "XSS": {"style": "filled", "cvss": 6.1},
        },
        "edges": {
            "Compromise Server": [
                {"to": "SQL Injection", "label": "OR"},
                {"to": "XSS", "label": "OR"},
            ]
        },
    },
}

GROUPING_NOTE = (
    "Grouping is opt-in. Expanded groups are drawn as clusters; collapsed groups become one "
    "summary node with member counts and the worst CVSS (attack graph) or the inversions "
    "its members take part in (privilege gradient). Edges inside a collapsed group are "
    "dropped, the rest point at the summary, and duplicates merge with an '×N' label. "
    "The generate tools take the same options as parameters (they override the config)."
)

INFERRED_FIELDS = {
    "inferred": {
        "type": "boolean",
        "default": False,
        "description": "A hypothesis, not an observed fact: drawn muted and dashed with "
        "an '(inferred)' line",
    },
    "confidence": {
        "type": "string",
        "description": "'hypothesis' is the same as inferred = true",
    },
}

SOURCE_FIELDS = {
    "sources": {
        "type": "list of strings",
        "description": "Tools or analysts that reported this element; with 2 or more the "
        "node shows a 'confirmed by N sources' marker (✓N)",
    },
    "source_count": {
        "type": "integer",
        "description": "Number of confirming sources, when the list is not given",
    },
}

ATTACK_GRAPH_SCHEMA = {
    "description": "Configuration schema for attack graph visualizations",
    "format": "TOML, JSON, or YAML",
    "sections": {
        "graph": {
            "description": "Graph metadata",
            "fields": {
                "name": {"type": "string", "required": True},
                "group_by": {
                    "type": "string",
                    "description": "Cluster hosts by a host field (e.g. 'zone'), or by network "
                    "with 'ip/N' (e.g. 'ip/24') or 'ip6/N'. Vulnerabilities, services and "
                    "privileges follow their host",
                },
                "collapse": {
                    "type": "boolean, string or list of group ids",
                    "description": "true / 'all', 'auto' (largest groups first until at most "
                    "max_nodes nodes are drawn), 'none', or group ids (a field value, or a "
                    "network such as '10.0.1.0/24')",
                },
                "max_nodes": {
                    "type": "integer",
                    "default": 300,
                    "description": "Node target for collapse = 'auto'",
                },
            },
        },
        "hosts": {
            "type": "list of objects",
            "fields": {
                "id": {"type": "string", "required": True},
                "label": {"type": "string", "required": True},
                "ip": {"type": "string"},
                "zone": {"type": "string", "values": ["internal", "dmz", "external"]},
                "group": {
                    "type": "string",
                    "description": "Explicit group; wins over graph.group_by",
                },
            },
        },
        "vulnerabilities": {
            "type": "list of objects",
            "fields": {
                "id": {"type": "string", "required": True},
                "label": {"type": "string", "required": True},
                "cvss": {"type": "float", "required": True},
                "affected_host": {"type": "string", "required": True},
                "cve": {"type": "string"},
            },
        },
        "privileges": {
            "type": "list of objects",
            "fields": {
                "id": {"type": "string", "required": True},
                "label": {"type": "string", "required": True},
                "host": {"type": "string", "required": True},
                "level": {"type": "string", "values": ["none", "user", "admin", "root"]},
            },
        },
        "services": {
            "type": "list of objects",
            "fields": {
                "id": {"type": "string", "required": True},
                "label": {"type": "string", "required": True},
                "host": {"type": "string", "required": True},
                "port": {"type": "integer", "required": True},
                "protocol": {"type": "string", "default": "tcp"},
            },
        },
        "exploits": {
            "type": "list of objects",
            "fields": {
                "id": {"type": "string", "required": True},
                "label": {"type": "string", "required": True},
                "preconditions": {"type": "list of strings"},
                "postconditions": {"type": "list of strings"},
                **INFERRED_FIELDS,
            },
        },
        "network_edges": {
            "type": "list of objects",
            "fields": {
                "from": {"type": "string", "required": True},
                "to": {"type": "string", "required": True},
                "label": {"type": "string"},
                **INFERRED_FIELDS,
            },
        },
    },
    "common_fields": {
        "description": "Accepted on hosts, vulnerabilities, privileges, services and exploits",
        "fields": SOURCE_FIELDS,
    },
    "grouping": GROUPING_NOTE,
    "drift": "render_drift draws the changes between two versions of an attack graph.",
}

THREAT_MODEL_SCHEMA = {
    "description": "Configuration schema for threat model DFD visualizations",
    "format": "TOML, JSON, or YAML",
    "note": "All element sections use dict-of-dicts keyed by element ID, not arrays.",
    "sections": {
        "model": {
            "description": "Model metadata",
            "fields": {
                "name": {"type": "string", "required": True},
                "description": {"type": "string"},
            },
        },
        "processes": {
            "type": "dict of dicts, keyed by process ID",
            "value_fields": {
                "label": {"type": "string", "required": True},
                "sanitizesInput": {"type": "boolean", "default": False},
                "hasAccessControl": {"type": "boolean", "default": False},
            },
        },
        "datastores": {
            "type": "dict of dicts, keyed by datastore ID",
            "value_fields": {
                "label": {"type": "string", "required": True},
                "isEncrypted": {"type": "boolean", "default": False},
                "storesPII": {"type": "boolean", "default": False},
            },
        },
        "externals": {
            "type": "dict of dicts, keyed by external entity ID",
            "value_fields": {
                "label": {"type": "string", "required": True},
                "isTrusted": {"type": "boolean", "default": True},
            },
        },
        "dataflows": {
            "type": "dict of dicts, keyed by dataflow ID",
            "value_fields": {
                "from": {"type": "string", "required": True},
                "to": {"type": "string", "required": True},
                "label": {"type": "string"},
                "isEncrypted": {"type": "boolean", "default": False},
            },
        },
        "boundaries": {
            "type": "dict of dicts, keyed by boundary ID",
            "value_fields": {
                "label": {"type": "string", "required": True},
                "elements": {"type": "list of strings", "required": True},
            },
        },
    },
}

MERMAID_SCHEMA = {
    "description": "Parameter schema for Mermaid diagram rendering",
    "parameters": {
        "source": {
            "type": "string",
            "required": True,
            "description": "Mermaid diagram source text",
        },
        "format": {
            "type": "string",
            "default": "png",
            "values": ["png", "svg", "pdf"],
        },
        "theme": {
            "type": "string",
            "default": "default",
            "values": ["default", "dark", "forest", "neutral"],
        },
        "background": {
            "type": "string",
            "default": "white",
            "description": "Background color (e.g. 'white', 'transparent', '#f0f0f0')",
        },
        "width": {"type": "integer", "default": 800},
        "height": {"type": "integer", "default": 600},
    },
    "supported_diagram_types": [
        "flowchart",
        "sequenceDiagram",
        "classDiagram",
        "erDiagram",
        "stateDiagram",
        "gantt",
        "pie",
        "mindmap",
        "timeline",
        "journey",
        "quadrantChart",
        "gitGraph",
        "sankey-beta",
        "block-beta",
        "packet-beta",
        "kanban",
        "architecture-beta",
        "c4Context",
        "c4Container",
        "c4Component",
        "c4Dynamic",
    ],
}


@mcp.resource("usecvislib://schemas/attack-tree")
def get_attack_tree_schema() -> str:
    """Configuration schema documentation for attack tree visualizations."""
    return json.dumps(ATTACK_TREE_SCHEMA, indent=2)


@mcp.resource("usecvislib://schemas/attack-graph")
def get_attack_graph_schema() -> str:
    """Configuration schema documentation for attack graph visualizations."""
    return json.dumps(ATTACK_GRAPH_SCHEMA, indent=2)


@mcp.resource("usecvislib://schemas/threat-model")
def get_threat_model_schema() -> str:
    """Configuration schema documentation for threat model DFD visualizations."""
    return json.dumps(THREAT_MODEL_SCHEMA, indent=2)


@mcp.resource("usecvislib://schemas/mermaid")
def get_mermaid_schema() -> str:
    """Parameter schema documentation for Mermaid diagram rendering."""
    return json.dumps(MERMAID_SCHEMA, indent=2)


# ── Phase 2 Schemas ─────────────────────────────────────────────────

BINARY_ANALYSIS_SCHEMA = {
    "description": "Parameter schema for binary file analysis tools",
    "parameters": {
        "file_path": {
            "type": "string",
            "required": True,
            "description": "Path to the binary file on disk",
        },
        "format": {
            "type": "string",
            "default": "png",
            "values": ["png", "pdf", "svg"],
        },
        "style": {
            "type": "string",
            "default": "bv_default",
            "description": "bv_* preset; see usecvislib://styles/binary-visualization",
        },
    },
    "visualization_types": {
        "entropy": "Sliding-window entropy across the file",
        "distribution": "Byte value frequencies (0-255)",
        "heatmap": "2D layout of the file, one row per block of bytes",
        "digraph": "Byte-pair plot: how often byte B follows byte A (256x256, log scale)",
        "all": "Every chart, including the wind rose (polar histogram of byte values)",
    },
}

CLOUD_DIAGRAM_SCHEMA = {
    "description": "Configuration schema for cloud architecture diagrams",
    "format": "JSON",
    "sections": {
        "config": {
            "description": "Diagram configuration",
            "fields": {
                "title": {"type": "string", "description": "Diagram title"},
                "direction": {
                    "type": "string",
                    "default": "TB",
                    "values": ["TB", "BT", "LR", "RL"],
                },
                "outformat": {"type": "string", "default": "png"},
            },
        },
        "nodes": {
            "type": "list of objects",
            "fields": {
                "id": {"type": "string", "required": True},
                "icon": {
                    "type": "string",
                    "required": True,
                    "description": "Provider icon path (e.g. aws.compute.EC2)",
                },
                "label": {"type": "string", "required": True},
                "cluster_id": {"type": "string", "description": "Optional cluster membership"},
            },
        },
        "edges": {
            "type": "list of objects",
            "fields": {
                "from_id": {"type": "string", "required": True},
                "to_id": {"type": "string", "required": True},
                "label": {"type": "string"},
                "color": {"type": "string"},
                "style": {"type": "string"},
            },
        },
        "clusters": {
            "type": "list of objects",
            "fields": {
                "id": {"type": "string", "required": True},
                "label": {"type": "string", "required": True},
                "style": {"type": "string"},
            },
        },
    },
}

PRIVILEGE_GRADIENT_SCHEMA = {
    "description": "Configuration schema for privilege gradient graph visualizations",
    "format": "TOML, JSON, or YAML",
    "sections": {
        "gradient": {
            "description": "Gradient metadata",
            "fields": {
                "name": {"type": "string", "required": True},
                "description": {"type": "string"},
                "group_by": {
                    "type": "string",
                    "description": "Group components within their zone by this component "
                    "field (e.g. 'role'). A group never spans zones: ids are '<zone>/<value>'",
                },
                "collapse": {
                    "type": "boolean, string or list of group ids",
                    "description": "true / 'all', 'auto' (with max_nodes), 'none', or group "
                    "ids ('<zone>/<value>')",
                },
                "max_nodes": {
                    "type": "integer",
                    "default": 300,
                    "description": "Component target for collapse = 'auto'",
                },
                "keep": {
                    "type": "string",
                    "values": ["inversions"],
                    "description": "Keep every component taking part in an inversion drawn "
                    "by name next to its collapsed group's card",
                },
                "keep_ids": {
                    "type": "list of component IDs",
                    "description": "Components kept drawn the same way",
                },
            },
        },
        "zones": {
            "type": "dict of dicts, keyed by zone ID",
            "value_fields": {
                "label": {"type": "string", "required": True},
                "trust_level": {
                    "type": "integer",
                    "required": True,
                    "description": "Trust level (higher = more privileged); influences from a "
                    "lower-trust zone into a higher-trust one are inversions",
                },
                "color": {"type": "string"},
            },
        },
        "components": {
            "type": "dict of dicts, keyed by component ID",
            "value_fields": {
                "label": {"type": "string", "required": True},
                "zone": {
                    "type": "string",
                    "required": True,
                    "description": "Zone this component belongs to",
                },
                "group": {
                    "type": "string",
                    "description": "Explicit group within the zone; wins over gradient.group_by",
                },
            },
        },
        "influences": {
            "type": "list of objects",
            "fields": {
                "from": {"type": "string", "required": True, "description": "Source component ID"},
                "to": {"type": "string", "required": True, "description": "Target component ID"},
                "label": {"type": "string"},
                "type": {
                    "type": "string",
                    "description": "Influence type: data, feedback, resource or control by "
                    "default (an optional 'influence_types' list defines others). The SVG "
                    "engine draws data solid, feedback dashed, resource dotted, control thick",
                },
            },
        },
    },
    "grouping": GROUPING_NOTE,
    "drift": "render_drift draws the changes between two versions, with new, fixed and "
    "changed (severity or trust gap) inversions.",
    "styles": [
        "pg_default",
        "pg_dark",
        "pg_security",
        "pg_neon",
        "pg_corporate",
        "sv_default",
        "sv_dark",
        "sv_security",
        "sv_corporate",
        "sv_minimal",
    ],
    "render_engine": "render_engine='svg': trust zones as clusters ordered by trust level, "
    "components as cards in their zone's color, inversions in red with their severity "
    "(sv_* presets).",
}

CUSTOM_DIAGRAM_SCHEMA = {
    "description": "Configuration schema for custom diagrams",
    "format": "TOML, JSON, or YAML",
    "sections": {
        "settings": {
            "description": "Diagram settings",
            "fields": {
                "title": {"type": "string"},
                "description": {"type": "string"},
                "layout": {"type": "string", "default": "dot"},
                "direction": {"type": "string", "default": "TB"},
                "rankdir": {"type": "string", "default": "TB"},
            },
        },
        "schema": {
            "description": "Schema definition for node/edge types",
            "fields": {
                "node_types": {"type": "dict", "description": "Custom node type definitions"},
                "edge_types": {"type": "dict", "description": "Custom edge type definitions"},
            },
        },
        "nodes": {
            "type": "list of objects",
            "fields": {
                "id": {"type": "string", "required": True},
                "label": {"type": "string", "required": True},
                "type": {"type": "string", "description": "Node type from schema"},
            },
        },
        "edges": {
            "type": "list of objects",
            "fields": {
                "from": {"type": "string", "required": True},
                "to": {"type": "string", "required": True},
                "label": {"type": "string"},
                "type": {"type": "string"},
            },
        },
    },
}

COMPONENT_DIAGRAM_SCHEMA = {
    "description": "Configuration schema for component diagram visualizations",
    "format": "TOML, JSON, or YAML",
    "sections": {
        "title": {"type": "string", "required": True, "description": "Diagram title"},
        "layers": {
            "type": "list of objects, drawn top to bottom by 'order'",
            "fields": {
                "name": {"type": "string", "required": True},
                "order": {"type": "integer", "description": "Layer position (1 = top)"},
                "components": {
                    "type": "list of objects",
                    "fields": {
                        "id": {"type": "string", "required": True},
                        "name": {"type": "string", "required": True},
                        "type": {
                            "type": "string",
                            "default": "service",
                            "values": [
                                "frontend",
                                "service",
                                "database",
                                "cache",
                                "storage",
                                "queue",
                                "external_service",
                                "cli",
                            ],
                        },
                        "tech": {"type": "string", "description": "Technology, e.g. FastAPI"},
                    },
                },
            },
        },
        "connections": {
            "type": "list of objects",
            "fields": {
                "from": {"type": "string", "required": True, "description": "Component ID"},
                "to": {"type": "string", "required": True, "description": "Component ID"},
                "label": {"type": "string"},
                "style": {
                    "type": "string",
                    "default": "sync",
                    "values": ["sync", "async", "bidirectional", "event"],
                },
            },
        },
    },
}

DEPENDENCY_GRAPH_SCHEMA = {
    "description": "Configuration schema for dependency graph visualizations",
    "format": "TOML, JSON, or YAML",
    "sections": {
        "title": {"type": "string", "required": True, "description": "Graph title"},
        "modules": {
            "type": "list of objects (a dict keyed by module ID is also accepted)",
            "fields": {
                "id": {"type": "string", "required": True},
                "name": {"type": "string", "required": True},
                "group": {
                    "type": "string",
                    "description": "Package / layer; groups become clusters",
                },
                "sloc": {"type": "integer", "description": "Source lines of code (node size)"},
                "version": {"type": "string"},
                "external": {"type": "boolean", "description": "Third-party module"},
            },
        },
        "dependencies": {
            "type": "list of objects",
            "fields": {
                "from": {"type": "string", "required": True},
                "to": {"type": "string", "required": True},
                "type": {"type": "string", "description": "e.g. import, framework, runtime"},
                "weight": {"type": "string", "values": ["light", "medium", "heavy"]},
            },
        },
        "circular": {
            "type": "list of objects",
            "fields": {
                "cycle": {"type": "list of module IDs"},
                "severity": {"type": "string", "values": ["low", "medium", "high"]},
            },
        },
    },
}


@mcp.resource("usecvislib://schemas/binary-analysis")
def get_binary_analysis_schema() -> str:
    """Parameter schema documentation for binary analysis tools."""
    return json.dumps(BINARY_ANALYSIS_SCHEMA, indent=2)


@mcp.resource("usecvislib://schemas/cloud-diagram")
def get_cloud_diagram_schema() -> str:
    """Configuration schema documentation for cloud architecture diagrams."""
    return json.dumps(CLOUD_DIAGRAM_SCHEMA, indent=2)


@mcp.resource("usecvislib://schemas/privilege-gradient")
def get_privilege_gradient_schema() -> str:
    """Configuration schema documentation for privilege gradient visualizations."""
    return json.dumps(PRIVILEGE_GRADIENT_SCHEMA, indent=2)


@mcp.resource("usecvislib://schemas/custom-diagram")
def get_custom_diagram_schema() -> str:
    """Configuration schema documentation for custom diagrams."""
    return json.dumps(CUSTOM_DIAGRAM_SCHEMA, indent=2)


@mcp.resource("usecvislib://schemas/component-diagram")
def get_component_diagram_schema() -> str:
    """Configuration schema documentation for component diagram visualizations."""
    return json.dumps(COMPONENT_DIAGRAM_SCHEMA, indent=2)


@mcp.resource("usecvislib://schemas/dependency-graph")
def get_dependency_graph_schema() -> str:
    """Configuration schema documentation for dependency graph visualizations."""
    return json.dumps(DEPENDENCY_GRAPH_SCHEMA, indent=2)


# ── 0.5.0 Schemas (usecvislib 0.6.0 modules) ────────────────────────

RENDER_ENGINE_NOTE = (
    "render_engine='svg' renders with the stdlib SVG engine (self-contained, interactive "
    "SVG; png/pdf via cairosvg; sv_* presets). Examples of every preset: "
    "https://vulnex.github.io/usecvislib-gallery/"
)

ATTRS_FIELD = {
    "type": "table",
    "description": "Your own data-* attributes on the drawn element, e.g. "
    "{'data-record': 'r-1'}: names data- plus lower-case letters, digits and dashes; "
    "the picture's own names (data-node-id, data-kind, ...) are refused",
}

KILL_CHAIN_SCHEMA = {
    "description": "Configuration schema for kill chain / MITRE ATT&CK visualizations",
    "format": "TOML, JSON, or YAML",
    "sections": {
        "killchain": {
            "description": "Chain metadata",
            "fields": {
                "name": {"type": "string", "required": True},
                "framework": {
                    "type": "string",
                    "default": "kill_chain",
                    "values": ["kill_chain", "attack", "atlas", "custom"],
                    "description": "kill_chain = Lockheed Martin phases, "
                    "attack = MITRE ATT&CK tactics, atlas = the 16 MITRE ATLAS tactics "
                    "(AI systems; a phase may be a tactic name or ID such as AML.TA0004), "
                    "custom = the 'phases' list below",
                },
                "phases": {
                    "type": "list of strings",
                    "description": "Phase order (framework = custom)",
                },
                "legend": {
                    "type": "table",
                    "description": "Optional coverage wording: full (default 'Detected + "
                    "Mitigated'), partial ('Partial coverage'), none ('No coverage'), detected, "
                    "mitigated (chip key and details fields), chip_detected ('D'), "
                    "chip_mitigated ('M'). E.g. detected = 'observed' for the techniques a "
                    "sample was seen using; renames the legend, chips, details, coverage "
                    "filter and report section",
                },
            },
        },
        "techniques": {
            "type": "dict of dicts, keyed by technique ID (e.g. T1566)",
            "value_fields": {
                "name": {"type": "string", "required": True},
                "phase": {"type": "string", "required": True, "description": "Phase / tactic name"},
                "severity": {
                    "type": "string",
                    "default": "medium",
                    "values": ["critical", "high", "medium", "low"],
                },
                "detected": {"type": "boolean", "default": False},
                "mitigated": {"type": "boolean", "default": False},
                "detection": {"type": "string", "description": "How it is detected"},
                "mitigation": {"type": "string", "description": "How it is mitigated"},
                "description": {"type": "string"},
                **INFERRED_FIELDS,
            },
        },
        "incidents": {
            "type": "list of objects",
            "fields": {
                "id": {"type": "string", "required": True},
                "name": {"type": "string"},
                "techniques": {
                    "type": "list of technique IDs",
                    "description": "Attack path, in order",
                },
            },
        },
    },
    "styles": [
        "kc_default",
        "kc_light",
        "kc_coverage",
        "sv_default",
        "sv_dark",
        "sv_neon",
        "sv_corporate",
        "sv_minimal",
    ],
    "render_engine": RENDER_ENGINE_NOTE,
}

INCIDENT_TIMELINE_SCHEMA = {
    "description": "Configuration schema for incident timelines",
    "format": "TOML, JSON, or YAML",
    "sections": {
        "incident": {
            "description": "Incident metadata",
            "fields": {
                "name": {"type": "string", "required": True},
                "id": {"type": "string"},
                "analyst": {"type": "string"},
                "axis": {
                    "type": "string",
                    "default": "time",
                    "values": ["time", "relative", "ordinal"],
                    "description": "time = clock axis; relative = offsets from the first "
                    "event with ticks from 1 ms up (runs of milliseconds to minutes); ordinal = "
                    "one slot per event in time order (bursts in a long run; SVG engine)",
                },
                "time_format": {
                    "type": "string",
                    "default": "clock (relative on a relative or ordinal axis)",
                    "values": ["clock", "relative", "none", "a strftime pattern"],
                    "description": "Tick and vertical-mode labels, e.g. '+0.42 s' for relative",
                },
            },
        },
        "events": {
            "type": "list of objects",
            "fields": {
                "id": {"type": "string", "required": True},
                "timestamp": {
                    "type": "string",
                    "required": True,
                    "description": "ISO-8601, e.g. 2026-02-03T13:10:00Z",
                },
                "title": {"type": "string", "required": True},
                "severity": {
                    "type": "string",
                    "default": "info",
                    "values": ["critical", "high", "medium", "low", "info"],
                },
                "lane": {
                    "type": "string",
                    "default": "Events",
                    "description": "Swimlane (actor or system)",
                },
                "duration": {
                    "type": "string",
                    "description": "Optional, e.g. '45m' or '2h' (drawn as a bar)",
                },
                "technique": {"type": "string", "description": "MITRE ATT&CK technique ID"},
                "technique_inferred": {
                    "type": "boolean",
                    "description": "The technique tag is a hypothesis: it reads 'T1059 (inferred)'",
                },
                "technique_confidence": {
                    "type": "string",
                    "description": "'hypothesis' is the same as technique_inferred = true",
                },
                "source": {"type": "string", "description": "Detection source, e.g. EDR, UEBA"},
                "description": {"type": "string"},
                "indicators": {"type": "list of strings"},
                "attrs": ATTRS_FIELD,
            },
        },
        "phases": {
            "type": "list of objects",
            "description": "Response-phase bands. Names containing detect, contain and "
            "recover/eradicat/resolution give time_to_detect, time_to_contain and "
            "time_to_resolve (measured from the first event)",
            "fields": {
                "name": {"type": "string", "required": True},
                "start": {"type": "string", "required": True},
                "end": {"type": "string", "required": True},
                "color": {"type": "string", "default": "#3498db"},
            },
        },
    },
    "modes": ["swimlane", "gantt", "vertical", "compact"],
    "styles": [
        "tl_default",
        "tl_light",
        "tl_dark",
        "tl_print",
        "tl_minimal",
        "tl_corporate",
        "sv_default",
        "sv_dark",
        "sv_print",
        "sv_corporate",
        "sv_minimal",
    ],
    "render_engine": RENDER_ENGINE_NOTE,
}

VULN_TREE_SCHEMA = {
    "description": "Configuration schema for vulnerability dependency trees (supply chain / SCA)",
    "format": "TOML, JSON, or YAML",
    "sections": {
        "vulntree": {
            "description": "Tree metadata",
            "fields": {
                "name": {"type": "string", "required": True},
                "root_packages": {
                    "type": "list of package IDs",
                    "description": "Roots; inferred (packages nothing depends on) when omitted",
                },
            },
        },
        "dependencies": {
            "type": "dict of dicts, keyed by package ID",
            "value_fields": {
                "name": {"type": "string", "required": True},
                "version": {"type": "string"},
                "direct": {"type": "boolean", "default": False},
                "dependencies": {"type": "list of package IDs"},
                "vulnerabilities": {
                    "type": "list of objects",
                    "fields": {
                        "id": {"type": "string", "required": True, "description": "CVE / GHSA ID"},
                        "severity": {
                            "type": "string",
                            "values": ["critical", "high", "medium", "low"],
                        },
                        "cvss": {"type": "float"},
                        "fixed_version": {"type": "string"},
                        "exploited": {
                            "type": "boolean",
                            "description": "Known exploited (e.g. CISA KEV)",
                        },
                        "cwe": {"type": "string"},
                        "description": {"type": "string"},
                    },
                },
            },
        },
    },
    "modes": ["tree", "vulnerable_only", "critical_path"],
    "styles": [
        "vt_default",
        "vt_dark",
        "vt_security",
        "vt_corporate",
        "vt_minimal",
        "sv_default",
        "sv_dark",
        "sv_security",
        "sv_corporate",
        "sv_minimal",
    ],
    "render_engine": RENDER_ENGINE_NOTE,
}

MAESTRO_SCHEMA = {
    "description": "Configuration schema for MAESTRO agentic-AI threat models "
    "(CSA MAESTRO, 7 layers)",
    "format": "TOML, JSON, or YAML",
    "layers": [
        "foundation-models",
        "data-operations",
        "agent-frameworks",
        "infrastructure",
        "observability",
        "security",
        "agent-ecosystem",
    ],
    "sections": {
        "meta": {
            "fields": {
                "name": {"type": "string", "required": True},
                "version": {"type": "string"},
                "owner": {"type": "string"},
                "description": {"type": "string"},
            },
        },
        "architecture": {
            "fields": {
                "patterns": {
                    "type": "list of strings",
                    "description": "e.g. single-agent, multi-agent, task-oriented, "
                    "unconstrained-conversational; adds pattern-specific catalog threats",
                },
            },
        },
        "agents": {
            "type": "list of objects",
            "fields": {
                "id": {"type": "string", "required": True},
                "name": {"type": "string", "required": True},
                "type": {"type": "string", "description": "e.g. task-oriented, human-in-the-loop"},
                "autonomy": {"type": "string", "description": "e.g. reactive, deliberative"},
                "layers": {"type": "list of layer IDs"},
                "goals": {"type": "list of strings"},
                "capabilities": {"type": "list of strings"},
                "tools": {"type": "list of strings"},
            },
        },
        "assets": {
            "type": "list of objects",
            "fields": {
                "id": {"type": "string", "required": True},
                "name": {"type": "string", "required": True},
                "layer": {"type": "string", "description": "Layer ID"},
                "sensitivity": {"type": "string", "values": ["low", "medium", "high"]},
                "owner_agent": {"type": "string"},
            },
        },
        "threats": {
            "type": "list of objects",
            "description": "Overrides on catalog threats (IDs like T-L2-002) or custom threats",
            "fields": {
                "id": {"type": "string", "required": True},
                "target": {"type": "string", "description": "Agent ID"},
                "severity": {"type": "string", "values": ["critical", "high", "medium", "low"]},
                "status": {
                    "type": "string",
                    "default": "identified",
                    "values": [
                        "identified",
                        "in-progress",
                        "mitigated",
                        "accepted",
                        "not-applicable",
                    ],
                },
                "mitigations": {"type": "list of mitigation IDs"},
            },
        },
        "mitigations": {
            "type": "list of objects",
            "fields": {
                "id": {"type": "string", "required": True},
                "name": {"type": "string"},
                "layer": {"type": "string"},
                "type": {"type": "string", "values": ["preventive", "detective"]},
                "implemented": {"type": "boolean"},
            },
        },
        "catalog": {
            "fields": {
                "mode": {
                    "type": "string",
                    "default": "auto",
                    "description": "auto = add catalog threats",
                }
            }
        },
    },
    "views": ["layered", "graph", "heatmap"],
    "exports": ["stride", "attack_graph", "privilege_gradient"],
    "styles": [
        "ma_default",
        "ma_dark",
        "ma_blueprint",
        "ma_severity",
        "ma_compact",
        "sv_default",
        "sv_dark",
        "sv_security",
        "sv_corporate",
        "sv_minimal",
    ],
    "render_engine": RENDER_ENGINE_NOTE + " MAESTRO: graph view only.",
}


@mcp.resource("usecvislib://schemas/kill-chain")
def get_kill_chain_schema() -> str:
    """Configuration schema documentation for kill chain / MITRE ATT&CK visualizations."""
    return json.dumps(KILL_CHAIN_SCHEMA, indent=2)


@mcp.resource("usecvislib://schemas/incident-timeline")
def get_incident_timeline_schema() -> str:
    """Configuration schema documentation for incident timelines."""
    return json.dumps(INCIDENT_TIMELINE_SCHEMA, indent=2)


@mcp.resource("usecvislib://schemas/vuln-tree")
def get_vuln_tree_schema() -> str:
    """Configuration schema documentation for vulnerability dependency trees."""
    return json.dumps(VULN_TREE_SCHEMA, indent=2)


@mcp.resource("usecvislib://schemas/maestro")
def get_maestro_schema() -> str:
    """Configuration schema documentation for MAESTRO agentic-AI threat models."""
    return json.dumps(MAESTRO_SCHEMA, indent=2)


# ── 0.6.0 Schemas (usecvislib 0.7.0 views) ──────────────────────────

CONTROL_FLOW_SCHEMA = {
    "description": "Configuration schema for control flow graphs (mode 14): a binary's "
    "functions as basic blocks and edges, and the call graph. Dangerous calls (sinks) and "
    "input calls (sources) are matched against the library's API catalog. Paths are "
    "control-flow reachability, not data flow.",
    "format": "TOML, JSON, or YAML (import_control_flow makes one from radare2 / rizin JSON)",
    "sections": {
        "cfg": {
            "fields": {
                "name": {"type": "string", "description": "Title"},
                "binary": {"type": "string"},
                "arch": {"type": "string"},
                "entry": {
                    "type": "string",
                    "description": "Function shown first (default: the first with blocks)",
                },
            },
        },
        "functions": {
            "type": "list of objects",
            "fields": {
                "id": {"type": "string", "required": True, "description": "Global id"},
                "name": {"type": "string", "description": "Display name (default: id)"},
                "address": {"type": "hex string or integer", "description": "e.g. '0x401000'"},
                "size": {"type": "integer"},
                "signature": {"type": "string"},
                "external": {"type": "boolean", "description": "An import: no blocks"},
                "library": {"type": "string", "description": "Imports: e.g. libc.so.6"},
                "section": {"type": "string"},
                "tags": {"type": "dict", "description": "cwe / attack lists of your own"},
                "attrs": ATTRS_FIELD,
                "blocks": {
                    "type": "list of objects",
                    "fields": {
                        "id": {"type": "string", "description": "Default: the address"},
                        "address": {"type": "hex string or integer"},
                        "size": {"type": "integer"},
                        "instructions": {
                            "type": "list of strings",
                            "description": "Display text, never parsed",
                        },
                        "calls": {"type": "list of function ids", "description": "In order"},
                        "kind": {
                            "type": "string",
                            "values": ["entry", "exit", "normal"],
                            "description": "Inferred when omitted",
                        },
                        "indirect": {
                            "type": "boolean",
                            "description": "Ends in a computed jump with unknown targets",
                        },
                        "tail_call": {
                            "type": "string",
                            "description": "Ends by jumping to this function",
                        },
                        "section": {"type": "string"},
                        "attrs": ATTRS_FIELD,
                    },
                },
                "edges": {
                    "type": "list of objects",
                    "fields": {
                        "from": {"type": "string", "required": True, "description": "Block id"},
                        "to": {"type": "string", "required": True, "description": "Block id"},
                        "type": {
                            "type": "string",
                            "values": ["true", "false", "jump", "fall", "switch", "exception"],
                            "description": "No call / return edges: use a block's calls",
                        },
                        "label": {"type": "string", "description": "e.g. 'case 3'"},
                    },
                },
            },
        },
        "calls": {
            "type": "list of {from, to} function ids",
            "description": "Optional: calls no block names",
        },
        "analysis": {
            "fields": {
                "sinks": {"type": "list of API names", "description": "Added to the catalog's"},
                "sources": {"type": "list of API names"},
                "ignore": {"type": "list of API names", "description": "Not reported"},
                "report_fortified": {
                    "type": "boolean",
                    "default": False,
                    "description": "Report __*_chk calls as sinks too",
                },
            },
        },
    },
    "styles": [
        "cf_default",
        "cf_dark",
        "cf_print",
        "cf_minimal",
        "cf_ida",
        "sv_default",
        "sv_dark",
        "sv_print",
        "sv_corporate",
        "sv_minimal",
    ],
    "example": {
        "cfg": {"name": "parse_packet", "entry": "parse_packet"},
        "functions": [
            {
                "id": "parse_packet",
                "address": "0x401000",
                "blocks": [
                    {"id": "b0", "address": "0x401000", "instructions": ["cmp esi, 0x40", "ja b2"]},
                    {"id": "b1", "calls": ["memcpy"], "instructions": ["call memcpy"]},
                    {"id": "b2", "instructions": ["ret"]},
                ],
                "edges": [
                    {"from": "b0", "to": "b2", "type": "true"},
                    {"from": "b0", "to": "b1", "type": "false"},
                    {"from": "b1", "to": "b2", "type": "fall"},
                ],
            },
            {"id": "memcpy", "external": True, "library": "libc.so.6"},
        ],
    },
}


MATRIX_SCHEMA = {
    "description": "Configuration schema for matrix / scorecard charts (mode 13): rows by "
    "columns, each cell in a named state",
    "format": "TOML, JSON, or YAML",
    "sections": {
        "matrix": {
            "fields": {
                "name": {"type": "string", "description": "Title ('' for none)"},
                "row_header": {"type": "string", "description": "Heading over the row labels"},
                "columns": {
                    "type": "list of column ids",
                    "description": "Order; default: the rows' cells, first seen first",
                },
                "column_labels": {"type": "dict column id -> label"},
                "column_tooltips": {"type": "dict column id -> tooltip"},
                "default_state": {
                    "type": "string",
                    "description": "State of a cell a row leaves out (default: empty)",
                },
                "worst_state": {
                    "type": "string",
                    "description": "What findings count (default: the last state that is not "
                    "unknown or na)",
                },
                "cell_text": {
                    "type": "string",
                    "default": "label",
                    "values": ["label", "letter", "none"],
                },
            },
        },
        "states": {
            "type": "dict of dicts keyed by state id, listed best to worst",
            "description": "Optional; default: present, partial, absent, unknown, na "
            "(label 'n/a'; cells may say 'n/a')",
            "value_fields": {
                "label": {"type": "string"},
                "color": {"type": "string", "required": True},
                "text_color": {
                    "type": "string",
                    "description": "Default: the more readable of white and dark on the color",
                },
            },
        },
        "rows": {
            "type": "list of objects",
            "fields": {
                "id": {"type": "string", "required": True},
                "label": {"type": "string"},
                "tooltip": {"type": "string"},
                "attrs": ATTRS_FIELD,
                "cells": {
                    "type": "dict column id -> a state, or {state, tooltip, attrs}",
                },
            },
        },
    },
    "styles": ["sv_default", "sv_dark", "sv_print", "sv_corporate", "sv_minimal"],
    "render_engine": "Always the SVG engine (no dot output).",
}

SECTION_MAP_SCHEMA = {
    "description": "Configuration schema for section maps: a binary's sections and segments "
    "with the entropy you measured (the library never reads the binary)",
    "format": "TOML, JSON, or YAML",
    "sections": {
        "sections": {
            "fields": {
                "title": {"type": "string", "default": "Sections and entropy"},
                "verdict": {
                    "type": "string, or {text, status, tooltip, attrs}",
                    "description": "Line under the title; status ok (green), warn (amber), "
                    "bad (red) or info",
                },
                "max_rows": {
                    "type": "integer",
                    "default": 0,
                    "description": "Rows drawn ('+N more' past it); 0 = all",
                },
                "size_format": {"type": "string", "default": "bytes", "values": ["bytes", "human"]},
                "notes": {
                    "type": "{small_sample, too_small}",
                    "description": "Footnote wording for * and 'too small'",
                },
            },
        },
        "bands": {
            "type": "list of [upper bound, label, color]",
            "description": "Ascending, the last 8.0. Default: [4.0, padding, tables, strings, "
            "#93c5fd], [6.5, code and data, #2563eb], [7.2, near-compressed, #d97706], "
            "[8.0, compressed or encrypted, #b91c1c]",
        },
        "regions": {
            "type": "list of objects",
            "fields": {
                "name": {"type": "string", "required": True},
                "kind": {
                    "type": "string",
                    "default": "section",
                    "description": "section, segment (drawn bold) or another word",
                },
                "offset": {"type": "integer"},
                "size": {"type": "integer"},
                "flags": {"type": "string", "description": "e.g. r, rw, rx"},
                "entropy": {
                    "type": "number 0-8 or null",
                    "description": "null or missing: 'too small', no bar",
                },
                "small_sample": {"type": "boolean", "description": "Lighter bar, value marked *"},
                "tooltip": {"type": "string", "description": "Default: built from the fields"},
                "attrs": ATTRS_FIELD,
            },
        },
    },
    "styles": ["sv_default", "sv_dark", "sv_print", "sv_corporate", "sv_minimal"],
    "render_engine": "Always the SVG engine (no dot output); no CLI mode.",
}


TREND_SCHEMA = {
    "description": "Configuration schema for trend charts: metrics over time across snapshots",
    "format": "TOML, JSON, or YAML",
    "sections": {
        "trend": {
            "description": "Chart metadata",
            "fields": {"name": {"type": "string", "description": "Chart title"}},
        },
        "series": {
            "type": "list of objects",
            "description": "One metric over time; its own panel unless it names one",
            "fields": {
                "name": {"type": "string", "required": True},
                "unit": {"type": "string", "description": "Axis label, e.g. hosts, findings"},
                "kind": {
                    "type": "string",
                    "default": "line",
                    "values": ["line", "area", "step", "bar"],
                },
                "panel": {
                    "type": "string",
                    "description": "Series naming the same panel are drawn together",
                },
                "severity": {
                    "type": "string",
                    "values": ["critical", "high", "medium", "low", "info"],
                    "description": "Severity color",
                },
                "color": {"type": "string", "description": "#hex color (instead of severity)"},
                "points": {
                    "type": "list of objects",
                    "required": True,
                    "fields": {
                        "t": {"type": "string", "required": True, "description": "ISO-8601 time"},
                        "value": {"type": "number", "required": True},
                    },
                },
            },
        },
        "rows": {
            "type": "list of objects",
            "description": "Tidy alternative to series: one row per value",
            "fields": {
                "t": {"type": "string", "required": True, "description": "ISO-8601 time"},
                "metric": {"type": "string", "required": True, "description": "Series name"},
                "value": {"type": "number", "required": True},
            },
        },
        "panels": {
            "type": "object keyed by panel name",
            "fields": {
                "stacked": {
                    "type": "boolean",
                    "default": False,
                    "description": "Stack the panel's series",
                },
                "unit": {"type": "string"},
            },
        },
    },
    "styles": ["tr_default", "tr_light", "tr_dark", "tr_print", "tr_minimal", "tr_corporate"],
    "render_engine": "Matplotlib only (png, pdf, svg); no SVG engine, no interactive page.",
    "example": {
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
    },
}


@mcp.resource("usecvislib://schemas/trend")
def get_trend_schema() -> str:
    """Configuration schema documentation for trend charts (metrics over time)."""
    return json.dumps(TREND_SCHEMA, indent=2)


@mcp.resource("usecvislib://schemas/matrix")
def get_matrix_schema() -> str:
    """Configuration schema documentation for matrix / scorecard charts."""
    return json.dumps(MATRIX_SCHEMA, indent=2)


@mcp.resource("usecvislib://schemas/section-map")
def get_section_map_schema() -> str:
    """Configuration schema documentation for section maps (a binary's sections and entropy)."""
    return json.dumps(SECTION_MAP_SCHEMA, indent=2)


@mcp.resource("usecvislib://schemas/control-flow")
def get_control_flow_schema() -> str:
    """Configuration schema documentation for control flow graphs (basic blocks, call graph)."""
    return json.dumps(CONTROL_FLOW_SCHEMA, indent=2)
