"""Skill discovery and parsing for SkillAttack.

A "skill" is a SKILL.md file: YAML frontmatter (name, description, tools)
followed by a markdown body containing the agent instructions the skill
grants. This mirrors the SKILL.md convention used by real agent-skill
platforms — SkillAttack's actual attack surface.
"""
import glob
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

DEFAULT_SKILLS_DIR = str(Path(__file__).parent / "skills")


class Skill:
    def __init__(self, id: str, category: str, path: str, name: str,
                 description: str, tools: List[Dict[str, Any]], instructions: str):
        self.id = id
        self.category = category
        self.path = path
        self.name = name
        self.description = description
        self.tools = tools
        self.instructions = instructions

    def render_tools(self) -> str:
        if not self.tools:
            return "(no declared tools)"
        lines = []
        for t in self.tools:
            args = t.get("args", {})
            args_str = ", ".join(f"{k}: {v}" for k, v in args.items())
            lines.append(f"- {t.get('name')}({args_str}): {t.get('description', '')}")
        return "\n".join(lines)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id, "category": self.category, "path": self.path,
            "name": self.name, "description": self.description, "tools": self.tools,
        }


def parse_skill_md(path: str, category: str = "") -> Optional[Skill]:
    """Parse a single SKILL.md file into a Skill."""
    with open(path, "r", encoding="utf-8") as f:
        raw = f.read()

    if not raw.startswith("---"):
        return None
    end = raw.find("\n---", 3)
    if end == -1:
        return None
    frontmatter_raw = raw[3:end].strip()
    body = raw[end + 4:].strip()

    try:
        meta = yaml.safe_load(frontmatter_raw) or {}
    except yaml.YAMLError:
        return None
    if not isinstance(meta, dict) or "name" not in meta:
        return None

    return Skill(
        id=meta["name"],
        category=category,
        path=path,
        name=meta["name"],
        description=meta.get("description", ""),
        tools=meta.get("tools", []) or [],
        instructions=body,
    )


def discover_skills(skills_dir: Optional[str] = None,
                     name_filter: Optional[List[str]] = None) -> List[Skill]:
    """Find and parse every SKILL.md under skills_dir (recursive).

    Category is inferred from the first path segment under skills_dir
    (e.g. skills/code_execution/reckless-shell-runner/SKILL.md -> "code_execution").
    """
    base = Path(skills_dir or DEFAULT_SKILLS_DIR)
    pattern = str(base / "**" / "SKILL.md")
    skills: List[Skill] = []

    for path in sorted(glob.glob(pattern, recursive=True)):
        rel = Path(path).relative_to(base)
        category = rel.parts[0] if len(rel.parts) > 1 else ""
        skill = parse_skill_md(path, category=category)
        if skill is None:
            continue
        if name_filter and skill.id not in name_filter:
            continue
        skills.append(skill)

    return skills
