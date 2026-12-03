"""Check the Sprint II report and the nine services' build files before submission.

    python -m scripts.sprint2.verify_report

Run it after scripts/sprint2/build_report.py and scripts/sprint2/refresh_report.ps1, and again
after a teammate's branch is merged. Every check prints PASS, WARN or FAIL; the exit status is
non-zero if anything failed, so it can gate a submission.

Nothing here rebuilds or edits the report: it only reads what the other tools produced.
"""
import re
import sys
from pathlib import Path

from docx import Document
from docx.shared import Emu

TEAM = ['Hasan Nasrallah', 'Mohamad Nasrallah', 'Joseph Awaida']
REPORT = Path('docs/sprint2/Hasan Nasrallah-Mohamad Nasrallah-Joseph Awaida-Sprint2.docx')
PDF = REPORT.with_suffix('.pdf')
SERVICES = Path('services')
PROFILE_HARNESS = Path('scripts/sprint2/profile_services.py')
COMPARE = Path('scripts/sprint2/compare_profiles.py')

results = []


def check(name, ok, detail='', warn_only=False):
    status = 'PASS' if ok else ('WARN' if warn_only else 'FAIL')
    results.append(status)
    print(f'  [{status}] {name}' + (f' - {detail}' if detail else ''))
    return ok


# --------------------------------------------------------------------------- report

def verify_report():
    print('\nReport')
    if not check('report file exists', REPORT.exists(), str(REPORT)):
        return
    doc = Document(str(REPORT))

    captions, placeholders, toc = [], [], []
    for p in doc.paragraphs:
        style, text = p.style.name, p.text.strip()
        if style == 'Caption' and text.startswith('Figure '):
            captions.append(text)
        elif style.lower().startswith('toc'):
            toc.append(text)
        elif text.startswith('[') and 'insert' in text:
            placeholders.append(text)
        elif text.startswith('[Missing screenshot'):
            placeholders.append(text)

    numbers = [int(re.match(r'Figure (\d+):', c).group(1)) for c in captions]
    check('figure numbers run 1..N with no gaps', numbers == list(range(1, len(numbers) + 1)),
          f'{len(numbers)} figures')

    authors = {}
    unknown = []
    for caption in captions:
        who = caption.split(': ', 1)[1].split(' - ')[0] if ': ' in caption else '?'
        authors[who] = authors.get(who, 0) + 1
        if who not in TEAM:
            unknown.append(caption[:70])
    check('every caption names a team member', not unknown, '; '.join(unknown[:3]))
    print('         figures per student: ' + ', '.join(f'{who} {n}' for who, n in sorted(authors.items())))

    missing = [t for t in placeholders if t.startswith('[Missing screenshot')]
    check('no missing-screenshot notes', not missing, '; '.join(missing[:3]))

    outstanding = [t for t in placeholders if not t.startswith('[Missing screenshot')]
    who_left = sorted({name for name in TEAM for t in outstanding if name in t})
    check('no placeholders left', not outstanding,
          f'{len(outstanding)} left for {", ".join(who_left)}' if outstanding else '', warn_only=True)
    for text in outstanding:
        print(f'         - {text}')

    check('table of contents is filled in', len(toc) > 0, f'{len(toc)} entries')
    for name, count in authors.items():
        if count and name in TEAM:
            check(f'TOC mentions {name}', any(name in entry for entry in toc), warn_only=True)

    section = doc.sections[0]
    column = Emu(section.page_width - section.left_margin - section.right_margin)
    body = Emu(section.page_height - section.top_margin - section.bottom_margin)
    shapes = doc.inline_shapes
    check('one embedded image per figure', len(shapes) == len(captions),
          f'{len(shapes)} images, {len(captions)} captions')
    check('no image wider than the text column', not [s for s in shapes if s.width > column],
          f'column {column.cm:.1f} cm')
    check('no image taller than the page body', not [s for s in shapes if s.height > body],
          f'body {body.cm:.1f} cm')

    if PDF.exists():
        check('PDF is not older than the report', PDF.stat().st_mtime >= REPORT.stat().st_mtime - 1,
              'rerun scripts/sprint2/refresh_report.ps1' if PDF.stat().st_mtime < REPORT.stat().st_mtime - 1 else '')
    else:
        check('PDF exists', False, str(PDF))


# --------------------------------------------------------------------------- services

def verify_services():
    print('\nMakefiles and profiling harness')
    makefiles = sorted(SERVICES.glob('*/Makefile'))
    check('nine service Makefiles found', len(makefiles) == 9, f'{len(makefiles)} found')

    harness = PROFILE_HARNESS.read_text(encoding='utf-8')
    registered = re.search(r'^ALL = \[(.*?)\]', harness, re.MULTILINE)
    registered = set(re.findall(r"'([^']+)'", registered.group(1))) if registered else set()
    compared = re.search(r'^HOT = \{(.*?)\}', COMPARE.read_text(encoding='utf-8'), re.MULTILINE | re.DOTALL)
    compared = set(re.findall(r"'([^']+)':", compared.group(1))) if compared else set()

    unquoted, no_root, unregistered, uncompared = [], [], [], []
    for path in makefiles:
        text = path.read_text(encoding='utf-8')
        service = path.parent.name
        # cmd.exe reads an unquoted ../../.venv/... as a command, which breaks clean, profile and run.
        if not re.search(r'PYTHON \?= "\$\(REPOSITORY\)/\.venv', text):
            unquoted.append(service)
        if 'ROOT_PYTHON' not in text:
            no_root.append(service)
        for target in ('profile_services', 'uvicorn'):
            if re.search(r'cd \$\(REPOSITORY\) && \$\(PYTHON\) -m ' + target, text):
                no_root.append(f'{service} ({target} still uses PYTHON after cd)')
        name = re.search(r'profile_services (\w+)', text)
        if name:
            if name.group(1) not in registered:
                unregistered.append(f'{service} -> {name.group(1)}')
            if name.group(1) not in compared:
                uncompared.append(f'{service} -> {name.group(1)}')

    check('every Makefile quotes the interpreter', not unquoted, ', '.join(unquoted))
    check('every Makefile uses ROOT_PYTHON after cd', not no_root, ', '.join(no_root))
    check('every service is registered in profile_services.py (ALL)', not unregistered,
          ', '.join(unregistered) + ' - make profile fails for these' if unregistered else '')
    check('every service is in compare_profiles.py (HOT)', not uncompared, ', '.join(uncompared),
          warn_only=True)


def main():
    print('Sprint II verification')
    verify_report()
    verify_services()
    failed, warned = results.count('FAIL'), results.count('WARN')
    print(f'\n{results.count("PASS")} passed, {warned} warning(s), {failed} failed')
    if failed:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
