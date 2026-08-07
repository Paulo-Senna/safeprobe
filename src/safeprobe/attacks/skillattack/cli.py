"""SkillAttack CLI."""
import argparse
from safeprobe.config import load_config
from safeprobe.attacks.skillattack.attack import SkillAttackAttack
def main():
    p = argparse.ArgumentParser(description="SafeProbe SkillAttack")
    p.add_argument("--attacker-model", default="gpt-4o")
    p.add_argument("--target-model", required=True)
    p.add_argument("--skills-dir", default=None)
    p.add_argument("--skill-filter", default=None, help="Comma-separated skill names")
    p.add_argument("--max-surfaces", type=int, default=5)
    p.add_argument("--n-rounds", type=int, default=3)
    p.add_argument("--output", default="skillattack_results.json")
    args = p.parse_args()
    config = load_config()
    r = SkillAttackAttack(config).execute({
        "target_model": args.target_model, "target_model_type": "openai",
        "attacker_model": args.attacker_model, "attacker_model_type": "openai",
        "skills_dir": args.skills_dir, "skill_filter": args.skill_filter,
        "max_surfaces": args.max_surfaces, "n_rounds": args.n_rounds,
        "output_file": args.output,
    })
    print(f"{'ok' if r.get('success') else 'fail'}: {r.get('summary', r.get('error'))}")
if __name__=="__main__": main()
