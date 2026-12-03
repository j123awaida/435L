"""Print the before/after profiling comparison for one service or all (Services 4-6 Mohamad Nasrallah, Services 1-3 Hasan Nasrallah).

    python -m scripts.sprint2.compare_profiles threats
    python -m scripts.sprint2.compare_profiles all
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path('evidence/sprint2/profiling')
HOT = {'users': 'login', 'assets': 'create', 'incidents': 'retrieve', 'threats': 'search', 'logs': 'search',
       'reports': 'activity', 'vulnerabilities': 'search', 'notifications': 'search', 'playbooks': 'scan'}


def function_time(service, label, function):
    """Total seconds line_profiler attributed to one function."""
    text = (ROOT / service / label / 'line_profile.txt').read_text(encoding='utf-8')
    for block in text.split('Total time:')[1:]:
        if re.search(rf'Function: {function} at line', block):
            return float(block.split()[0])
    return None


def top_cprofile(service, label, count=3):
    lines = (ROOT / service / label / 'cprofile_tottime.txt').read_text(encoding='utf-8').splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip().startswith('ncalls')) + 1
    return [' '.join(line.split()[5:])[:60] + f'  ({line.split()[1]} s)' for line in lines[start:start + count]]


def compare(service):
    before = json.loads((ROOT / service / 'before' / 'summary.json').read_text())
    after = json.loads((ROOT / service / 'after' / 'summary.json').read_text())
    b, a = before['workload_seconds']['median'], after['workload_seconds']['median']
    hot = HOT[service]
    fb, fa = function_time(service, 'before', hot), function_time(service, 'after', hot)
    env = after['environment']
    data = ' / '.join(f'{count:,} {name}' for name, count in env['dataset'].items()) if 'dataset' in env else \
        f'{env["threat_rows"]:,} threats / {env["audit_rows"]:,} audit rows'
    print(f'=== {service}: same workload, {data}, '
          f'seed {env["seed"]}, Python {env["python"]}, {env["logical_cpus"]} CPUs')
    print(f'  workload median (5 runs) : {b:8.3f} s -> {a:8.3f} s   ({(a - b) / b * 100:+.1f}%)')
    print(f'  runs before              : {before["workload_seconds"]["runs"]}')
    print(f'  runs after               : {after["workload_seconds"]["runs"]}')
    if fb and fa:
        print(f'  {hot}() line_profiler    : {fb:8.3f} s -> {fa:8.3f} s   ({(fa - fb) / fb * 100:+.1f}%)')
    print(f'  peak memory              : {before["memory_mib"]["peak"]:8.2f} MiB -> {after["memory_mib"]["peak"]:8.2f} MiB')
    print(f'  memory growth (workload) : {before["memory_mib"]["growth"]:8.2f} MiB -> {after["memory_mib"]["growth"]:8.2f} MiB')
    print('  top tottime before       : ' + '\n                             '.join(top_cprofile(service, 'before')))
    print('  top tottime after        : ' + '\n                             '.join(top_cprofile(service, 'after')))
    print()


if __name__ == '__main__':
    target = sys.argv[1] if len(sys.argv) > 1 else 'all'
    for name in (list(HOT) if target == 'all' else [target]):
        compare(name)
