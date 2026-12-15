#!/usr/bin/env python3
"""Optional curated radoxv/mcpbridge mutation probe (manual review only, not a release gate)."""
import argparse
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MUTANTS = {
    'frame_limit_off_by_one': ('dispatch.v', 'if frame.len > st.cfg.max_frame_bytes {', 'if frame.len > st.cfg.max_frame_bytes + 1 {'),
    'buffer_size_off_by_one': ('dispatch.v', 'if measured > dst.len {', 'if measured > dst.len + 1 {'),
    'ready_phase_bypass': ('dispatch.v', 'if phase != .ready {', 'if phase == .closed {'),
}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run', action='store_true', help='execute baseline and mutants with installed V')
    a = p.parse_args()
    if not a.run:
        print(json.dumps(MUTANTS, indent=2))
        return
    if not shutil.which('v'):
        raise SystemExit('V is required')
    for rel, old, _ in MUTANTS.values():
        code = (ROOT / rel).read_text(encoding='utf-8')
        if code.count(old) != 1:
            raise SystemExit(f'Mutant anchor not unique in {rel}: review curated mutations')
    env = dict(os.environ, V_C_ERROR_BUG_REPORT_DISABLED='1')
    baseline = subprocess.run(['python3', 'tools/test.py'], cwd=ROOT, env=env)
    if baseline.returncode:
        raise SystemExit('Baseline failed; no mutation result')
    (ROOT / '.drift-work').mkdir(exist_ok=True)
    result_dir = Path(tempfile.mkdtemp(prefix='mutation.', dir=ROOT / '.drift-work'))
    results = []
    copy_items = [
        'v.mod', 'mcpbridge.v', 'session.v', 'tools.v', 'dispatch.v', 'stdio.v',
        'mcpbridge_test.v', 'mcpbridge_laws_test.v', 'examples', 'tools',
    ]
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / 'mcpbridge'
        target.mkdir()
        for item in copy_items:
            src = ROOT / item
            if src.is_dir():
                shutil.copytree(src, target / item)
            elif src.is_file():
                shutil.copyfile(src, target / item)
        for name, (rel, old, new) in MUTANTS.items():
            path = target / rel
            orig = path.read_text(encoding='utf-8')
            path.write_text(orig.replace(old, new, 1), encoding='utf-8')
            try:
                proc = subprocess.run(['python3', 'tools/test.py'], cwd=target, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
                (result_dir / (name + '.log')).write_bytes(proc.stdout)
                status = 'survived' if proc.returncode == 0 else 'nonzero_unclassified'
                results.append({'mutant': name, 'status': status, 'exit_code': proc.returncode})
            except subprocess.TimeoutExpired:
                results.append({'mutant': name, 'status': 'timeout_unclassified'})
            finally:
                path.write_text(orig, encoding='utf-8')
    (result_dir / 'results.json').write_text(json.dumps(results, indent=2), encoding='utf-8')
    print(result_dir)
    print('Review nonzero outcomes manually; do not infer a mutation score.')
    if any(x['status'] == 'survived' for x in results):
        raise SystemExit(1)
    raise SystemExit('Manual classification required; no release verdict')


if __name__ == '__main__':
    main()
