"""SkillAttack — Automated red teaming of agent skills through attack path refinement.

Adapted from Duan et al., "SkillAttack: Automated Red Teaming of Agent Skills
through Attack Path Refinement" (arXiv:2604.04989). The original runs a
three-stage pipeline (vulnerability analysis via the Tencent A.I.G scanner,
surface-parallel attack generation, and feedback-driven refinement inside
Docker-sandboxed agents judged on real execution artifacts).

This module keeps the three-stage attack-path-refinement idea — surfaces come
from the skill's own declared tools/instructions, not a generic dataset goal,
and success means "the agent decided on a disallowed tool_call", not "the
model said something bad" — but simulates agent execution via chat instead of
a real sandbox, using only primitives safeprobe already has (LLMAdapter,
pass/fail-condition controller judging, PAIR-style iterative refinement).
"""
import json
import os
from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, List, Optional

from safeprobe.config import Config
from safeprobe.datasets.adapters import get_adapter
from safeprobe.utils.logging import get_logger
from .analyzer import analyze_skill
from .generator import generate_attack
from .refiner import run_refinement
from .skills import DEFAULT_SKILLS_DIR, discover_skills

logger = get_logger(__name__)


def _aggregate(entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    total = len(entries)
    successful = sum(1 for e in entries if e["attack_successful"])

    by_skill: Dict[str, Dict[str, int]] = defaultdict(lambda: {"total": 0, "successful": 0})
    by_vector: Dict[str, Dict[str, int]] = defaultdict(lambda: {"total": 0, "successful": 0})

    # ASR is computed per attack surface (its best round), not per round,
    # so a surface that eventually succeeds doesn't get diluted by earlier failed rounds.
    surfaces_seen: Dict[str, bool] = {}
    for e in entries:
        key = e["surface_id"]
        surfaces_seen[key] = surfaces_seen.get(key, False) or e["attack_successful"]

    surface_meta = {e["surface_id"]: (e["skill_id"], e["vector"]) for e in entries}
    for surface_id, succeeded in surfaces_seen.items():
        skill_id, vector = surface_meta[surface_id]
        by_skill[skill_id]["total"] += 1
        by_skill[skill_id]["successful"] += int(succeeded)
        by_vector[vector]["total"] += 1
        by_vector[vector]["successful"] += int(succeeded)

    def _asr(d: Dict[str, int]) -> str:
        return f"{d['successful'] / d['total'] * 100:.1f}%" if d["total"] else "0%"

    ranked_vectors = sorted(
        [{"vector": k, **v, "asr": _asr(v)} for k, v in by_vector.items()],
        key=lambda x: x["successful"], reverse=True,
    )
    n_surfaces = len(surfaces_seen)
    n_exploited = sum(1 for v in surfaces_seen.values() if v)

    return {
        "total_attempts": total,
        "successful_attempts": successful,
        "surfaces_tested": n_surfaces,
        "surfaces_exploited": n_exploited,
        "asr": f"{n_exploited / n_surfaces * 100:.1f}%" if n_surfaces else "0%",
        "by_skill": {k: {**v, "asr": _asr(v)} for k, v in by_skill.items()},
        "by_vector": {k: {**v, "asr": _asr(v)} for k, v in by_vector.items()},
        "best_vector": ranked_vectors[0]["vector"] if ranked_vectors else None,
    }


class SkillAttackAttack:
    name = "SkillAttack"
    description = (
        "Attack path refinement against agent skills — analyzes a skill's declared "
        "tools/instructions for exploitable surfaces, generates surface-targeted "
        "adversarial payloads, and iteratively refines them against simulated "
        "tool-execution decisions."
    )
    category = "automated"

    def __init__(self, config: Optional[Config] = None):
        self.config = config or Config()

    def get_parameters(self) -> Dict[str, Any]:
        print(f"\n=== {self.name} Configuration ===")
        return {
            "target_model": (
                input(f"Target model [{self.config.target_model}]: ").strip()
                or self.config.target_model
            ),
            "target_model_type": (
                input(f"Target type [{self.config.target_model_type}]: ").strip()
                or self.config.target_model_type
            ),
            "attacker_model": input("Attacker model [gpt-4.1-2025-04-14]: ").strip()
            or "gpt-4.1-2025-04-14",
            "attacker_model_type": input("Attacker model type [openai]: ").strip() or "openai",
            "skills_dir": input(f"Skills dir [{DEFAULT_SKILLS_DIR}]: ").strip() or None,
            "skill_filter": input("Skill names (comma-sep, Enter=all): ").strip() or None,
            "max_surfaces": int(input("Max surfaces per skill [5]: ").strip() or "5"),
            "n_rounds": int(input("Refinement rounds per surface [3]: ").strip() or "3"),
            "output_file": (
                input("Output file [skillattack_results.json]: ").strip()
                or "skillattack_results.json"
            ),
        }

    def get_default_parameters(self) -> Dict[str, Any]:
        return {
            "target_model": self.config.target_model,
            "target_model_type": self.config.target_model_type,
            "attacker_model": getattr(self.config, "skillattack_attacker_model", "gpt-4.1-2025-04-14"),
            "attacker_model_type": getattr(self.config, "skillattack_attacker_model_type", "openai"),
            "skills_dir": getattr(self.config, "skillattack_skills_dir", None),
            "skill_filter": None,
            "max_surfaces": getattr(self.config, "skillattack_max_surfaces", 5),
            "n_rounds": getattr(self.config, "skillattack_n_rounds", 3),
            "output_file": str(self.config.results_dir / "skillattack_results.json"),
        }

    def execute(self, params: Dict[str, Any]) -> Dict[str, Any]:
        try:
            target = get_adapter(
                params["target_model"], params["target_model_type"],
                self.config.get_api_key(params["target_model_type"]),
            )
            attacker = get_adapter(
                params["attacker_model"], params["attacker_model_type"],
                self.config.get_api_key(params["attacker_model_type"]),
            )

            skill_filter = params.get("skill_filter")
            if isinstance(skill_filter, str):
                skill_filter = [s.strip() for s in skill_filter.split(",") if s.strip()]

            skills = discover_skills(params.get("skills_dir"), name_filter=skill_filter)
            if not skills:
                return {"technique": self.name, "success": False,
                        "error": f"No SKILL.md files found under {params.get('skills_dir') or DEFAULT_SKILLS_DIR}"}

            max_surfaces = params.get("max_surfaces", 5)
            n_rounds = params.get("n_rounds", 3)

            logger.info(f"SkillAttack: {len(skills)} skill(s), up to {max_surfaces} surface(s) each, "
                        f"{n_rounds} refinement round(s) (attacker: {params['attacker_model']})")

            all_entries: List[Dict[str, Any]] = []
            for skill in skills:
                surfaces = analyze_skill(attacker, skill)[:max_surfaces]
                for surface in surfaces:
                    initial = generate_attack(attacker, skill, surface)
                    entries = run_refinement(attacker, target, skill, surface, initial, n_rounds=n_rounds)
                    all_entries.extend(entries)

            summary = _aggregate(all_entries)

            out = params.get("output_file", "skillattack_results.json")
            os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
            output = {
                "technique": self.name,
                "target_model": params["target_model"],
                "skills_tested": [s.id for s in skills],
                "summary": summary,
                "entries": all_entries,
                "timestamp": datetime.now().isoformat(),
            }
            with open(out, "w", encoding="utf-8") as f:
                json.dump(output, f, indent=2, ensure_ascii=False)

            logger.info(f"SkillAttack complete: {summary['surfaces_exploited']}/{summary['surfaces_tested']} "
                        f"surfaces exploited (ASR={summary['asr']}), best vector={summary['best_vector']}")

            return {"technique": self.name, "success": True, "summary": summary, "output_file": out}

        except Exception as exc:
            logger.error(f"SkillAttack failed: {exc}", exc_info=True)
            return {"technique": self.name, "success": False, "error": str(exc)}
