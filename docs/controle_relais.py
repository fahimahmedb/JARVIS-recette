"""Compare deux journaux unittest -v sans exécuter le code testé. Python 3.9+."""
import argparse
from pathlib import Path
import re
import sys

CASE = re.compile(r"^(test\w*) \(([\w.]+)\)(?:\s+\.{3}\s*(.*))?$")
SUMMARY = re.compile(r"^Ran (\d+) tests? in [0-9.]+s$")
END = re.compile(r"^OK(?: \(skipped=(\d+)\))?$")

def load(path):
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    summaries = [(i, SUMMARY.fullmatch(s.strip())) for i, s in enumerate(lines)]
    summaries = [(i, m) for i, m in summaries if m]
    if len(summaries) != 1:
        raise ValueError(f"{path}: il faut une seule suite complète")
    i, summary = summaries[0]
    tail = [s.strip() for s in lines[i+1:] if s.strip()]
    end = END.fullmatch(tail[0]) if len(tail) == 1 else None
    if not end:
        raise ValueError(f"{path}: verdict final absent, négatif ou ambigu")
    tests, pending = {}, None
    for raw in lines[:i]:
        line = raw.strip()
        m = CASE.fullmatch(line)
        if m:
            if pending:
                raise ValueError("résultat introuvable pour " + pending)
            name, cls, result = m.groups()
            pending = cls if cls.endswith("." + name) else cls + "." + name
            if pending in tests:
                raise ValueError("doublon " + pending)
            line = result or ""
        elif " ... " in line:
            line = line.rsplit(" ... ", 1)[-1]
        if re.match(r"^(ERROR|FAIL|expected failure|unexpected success)\b",line):
            raise ValueError("anomalie dans la sortie de test")
        if pending and (line == "ok" or line.startswith("skipped ")):
            tests[pending] = line
            pending = None
    if pending or not tests or len(tests) != int(summary[1]):
        raise ValueError(f"{path}: identités incomplètes ou format non pris en charge")
    if sum(v != "ok" for v in tests.values()) != int(end[1] or "0"):
        raise ValueError(f"{path}: nombre de tests ignorés incohérent")
    return tests

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("base")
    p.add_argument("candidate")
    p.add_argument("--base-rc", type=int, required=True)
    p.add_argument("--candidate-rc", type=int, required=True)
    p.add_argument("--p01", action="store_true")
    p.add_argument("--require", action="append", default=[], metavar="SUFFIXE_TEST")
    args = p.parse_args()
    if args.base_rc or args.candidate_rc:
        raise ValueError("code retour non nul, examiner la première erreur")
    base, candidate = load(args.base), load(args.candidate)
    missing = sorted(base.keys() - candidate.keys())
    if missing:
        raise ValueError(f"{len(missing)} tests disparus, dont {missing[:3]}")
    skips = {k:v for k,v in base.items() if v != "ok"}
    new_skips = [k for k,v in candidate.items() if v != "ok" and skips.get(k) != v]
    if new_skips:
        raise ValueError("ignores nouveaux ou motifs modifiés " + str(new_skips[:3]))
    passed = {k for k,v in candidate.items() if v == "ok"}
    if args.p01:
        if len(base) != 452 or len(skips) != 12:
            raise ValueError("référence P0.1 différente des 452 dont 12 ignorés prévus")
        for mod, minimum in (("test_m03_document_withdrawal",7),
                             ("test_m04_exact_tool_revision",4),
                             ("test_p01_withdrawal_multiproject_regression",1)):
            if sum(mod in key.split(".")[:-1] for key in passed) < minimum:
                raise ValueError("couverture critique insuffisante " + mod)
        args.require.append("test_kills_child_on_observed_stop_with_and_without_stdout_eof")
    for suffix in args.require:
        if not any(k == suffix or k.endswith("."+suffix) for k in passed):
            raise ValueError("test exigé absent ou non réussi " + suffix)
    print(f"COMPARAISON_OK base={len(base)} candidat={len(candidate)} "
          f"réussis={len(passed)} ignorés={len(candidate)-len(passed)} "
          f"ajoutés={len(candidate)-len(base)} disparus=0 nouveaux_ignorés=0")
    print("Portée limitée aux journaux. Vérifier séparément sources, assertions, identité et effets.")

if __name__ == "__main__":
    try:
        main()
    except (OSError,ValueError) as err:
        print("A_VERIFIER", err, file=sys.stderr)
        sys.exit(2)
