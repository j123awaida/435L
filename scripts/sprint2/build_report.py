"""Build the Sprint II Word report (Mohamad Nasrallah's sections, team skeleton for the others).

    python -m scripts.sprint2.build_report

Every figure is a screenshot captured from a real console window by scripts/sprint2/capture_all.ps1
and every number in the text is read from a file the tools generated (JUnit XML, coverage XML,
profiling summaries, the index benchmark), so the report cannot drift from the evidence.
Output: docs/sprint2/Hasan Nasrallah-Mohamad Nasrallah-Joseph Awaida-Sprint2.docx
"""
import json
import re
import xml.etree.ElementTree as ElementTree
from contextlib import contextmanager
from datetime import date
from pathlib import Path

from docx import Document
from docx.enum.section import WD_ORIENT
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ME = 'Mohamad Nasrallah'
TEAM = ['Hasan Nasrallah', 'Mohamad Nasrallah', 'Joseph Awaida']
SHOTS = Path('evidence/sprint2/screenshots')
PROFILES = Path('evidence/sprint2/profiling')
OUTPUT = Path('docs/sprint2') / ('-'.join(TEAM) + '-Sprint2.docx')
REPO_URL = 'https://github.com/j123awaida/435L'
SERVICES = {
    's4': ('Service 4', 'Threat Intelligence', 'services/threat_intelligence', 'threats', 8004, 18004),
    's5': ('Service 5', 'Security Audit Logging', 'services/audit_logging', 'logs', 8005, 18005),
    's6': ('Service 6', 'Security Reports', 'services/security_reports', 'reports', 8006, 18006),
}
MISSING = []
# A teammate whose own builder can write his sections straight into this report. His script
# reuses the Report class below and reads ME and SHOTS when it writes a caption, so
# authored_by() swaps both around each section and every figure keeps one running number.
JOSEPH = 'Joseph Awaida'
TEAMMATE_SHOTS = {
    'Hasan Nasrallah': Path('evidence/sprint2/screenshots/hasan'),
    JOSEPH: Path('evidence/sprint2/screenshots/joseph'),
}
_DROP_NEXT_H1 = False
_HEADING_SHIFT = 0


# --------------------------------------------------------------------------- evidence readers

def junit(service_dir):
    path = Path(service_dir) / 'target' / 'reports' / 'pytest.xml'
    if not path.exists():
        return None
    suite = ElementTree.parse(path).getroot()
    suite = suite if suite.tag == 'testsuite' else suite.find('testsuite')
    total, failures, errors, skipped = (int(suite.get(k, 0)) for k in ('tests', 'failures', 'errors', 'skipped'))
    return {'total': total, 'passed': total - failures - errors - skipped, 'failed': failures + errors,
            'skipped': skipped, 'seconds': float(suite.get('time', 0))}


def coverage(service_dir):
    path = Path(service_dir) / 'target' / 'reports' / 'coverage.xml'
    if not path.exists():
        return None
    root = ElementTree.parse(path).getroot()
    files = {Path(c.get('filename')).name: (float(c.get('line-rate')) * 100, float(c.get('branch-rate', 0)) * 100)
             for c in root.iter('class')}
    return {'line': float(root.get('line-rate')) * 100, 'branch': float(root.get('branch-rate')) * 100, 'files': files}


def profile(service, label):
    return json.loads((PROFILES / service / label / 'summary.json').read_text())


def function_seconds(service, label, function):
    text = (PROFILES / service / label / 'line_profile.txt').read_text(encoding='utf-8')
    for block in text.split('Total time:')[1:]:
        if re.search(rf'Function: {function} at line', block):
            return float(block.split()[0])
    return None


def hot_line(service, label, function):
    """(line number, % time, source) of the costliest line of one profiled function."""
    text = (PROFILES / service / label / 'line_profile.txt').read_text(encoding='utf-8')
    for block in text.split('Total time:')[1:]:
        if re.search(rf'Function: {function} at line', block):
            rows = [re.match(r'\s*(\d+)\s+\d+\s+[\d.]+\s+[\d.]+\s+([\d.]+)\s+(.*)', line) for line in block.splitlines()]
            rows = [r for r in rows if r]
            best = max(rows, key=lambda r: float(r.group(2)))
            return int(best.group(1)), float(best.group(2)), best.group(3).strip()
    return None


def rejected_range():
    """Speed-up range of the rejected candidate indexes, from the latest benchmark run."""
    results = json.loads(Path('evidence/sprint2/indexing/benchmark.json').read_text())['results']
    speedups = [r['speedup'] for r in results if r['decision'] == 'rejected']
    return f'{min(speedups)}x-{max(speedups)}x'


# --------------------------------------------------------------------------- document helpers

class Report:
    def __init__(self):
        self.doc = Document()
        self.figure = 0
        self.table_count = 0
        section = self.doc.sections[0]
        section.left_margin = section.right_margin = Cm(2.0)
        section.top_margin = section.bottom_margin = Cm(2.0)
        styles = self.doc.styles
        styles['Normal'].font.name = 'Calibri'
        styles['Normal'].font.size = Pt(10.5)
        for name, size in (('Heading 1', 16), ('Heading 2', 13), ('Heading 3', 11.5), ('Heading 4', 10.5)):
            styles[name].font.size = Pt(size)
            styles[name].font.color.rgb = RGBColor(0x1F, 0x3A, 0x5F)
        styles['Caption'].font.size = Pt(9)
        styles['Caption'].font.italic = True
        styles['Caption'].font.color.rgb = RGBColor(0x33, 0x33, 0x33)
        footer = section.footer.paragraphs[0]
        footer.text = 'EECE 435L Software Tools Lab - Fall 2026-2027 - Sprint II'
        footer.alignment = WD_ALIGN_PARAGRAPH.CENTER
        footer.runs[0].font.size = Pt(8)

    def heading(self, text, level=1):
        global _DROP_NEXT_H1
        if _DROP_NEXT_H1 and level == 1:
            _DROP_NEXT_H1 = False  # this report already wrote the shared numbered heading
            return None
        if _HEADING_SHIFT:
            if level == 1:
                text = re.sub(r'^\d+\.\s+', '', text)  # their numbering, inside one of my sections
            level += _HEADING_SHIFT
        return self.doc.add_heading(text, level)

    def para(self, text, bold_prefix=None, italic=False):
        p = self.doc.add_paragraph()
        if bold_prefix:
            p.add_run(bold_prefix).bold = True
        run = p.add_run(text)
        run.italic = italic
        p.paragraph_format.space_after = Pt(4)
        return p

    def bullets(self, items):
        for item in items:
            p = self.doc.add_paragraph(style='List Bullet')
            if isinstance(item, tuple):
                p.add_run(item[0]).bold = True
                p.add_run(item[1])
            else:
                p.add_run(item)
            p.paragraph_format.space_after = Pt(1)

    def code(self, text, size=7.5):
        p = self.doc.add_paragraph()
        p.paragraph_format.space_after = Pt(4)
        shading = OxmlElement('w:shd')
        shading.set(qn('w:val'), 'clear')
        shading.set(qn('w:fill'), 'F2F2F2')
        p._p.get_or_add_pPr().append(shading)
        for i, line in enumerate(text.rstrip().splitlines()):
            run = p.add_run(line)
            run.font.name = 'Consolas'
            run._element.rPr.rFonts.set(qn('w:eastAsia'), 'Consolas')
            run.font.size = Pt(size)
            if i < len(text.rstrip().splitlines()) - 1:
                run.add_break()

    def file(self, path, start=None, end=None, title=None):
        lines = Path(path).read_text(encoding='utf-8').splitlines()
        excerpt = lines[start:end]
        label = title or f'{path}' + (f' (lines {start + 1}-{(end or len(lines))})' if start or end else '')
        self.para(label, italic=True)
        self.code('\n'.join(excerpt))

    def table(self, rows, widths=None, header=True, size=8.5):
        table = self.doc.add_table(rows=len(rows), cols=len(rows[0]))
        table.style = 'Light Grid Accent 1'
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        for r, row in enumerate(rows):
            for c, value in enumerate(row):
                cell = table.cell(r, c)
                cell.text = ''
                run = cell.paragraphs[0].add_run(str(value))
                run.font.size = Pt(size)
                run.bold = header and r == 0
                if widths:
                    cell.width = Cm(widths[c])
        self.doc.add_paragraph().paragraph_format.space_after = Pt(2)
        return table

    def shot(self, name, service, requirement, operation, explanation, width=17.0):
        """Screenshot + caption naming student, service, requirement and operation + explanation."""
        path = SHOTS / f'{name}.png'
        if not path.exists():
            MISSING.append(name)
            self.para(f'[Missing screenshot {name}.png - run scripts/sprint2/capture_all.ps1]', italic=True)
            return
        self.figure += 1
        picture = self.doc.add_paragraph()
        picture.alignment = WD_ALIGN_PARAGRAPH.CENTER
        picture.paragraph_format.keep_with_next = True
        picture.add_run().add_picture(str(path), width=Cm(width))
        caption = self.doc.add_paragraph(style='Caption')
        caption.alignment = WD_ALIGN_PARAGRAPH.CENTER
        caption.paragraph_format.keep_with_next = True
        caption.add_run(f'Figure {self.figure}: {ME} - {service} - {requirement} - {operation}')
        self.para(explanation, bold_prefix='Explanation: ')

    def toc(self):
        paragraph = self.doc.add_paragraph()
        run = paragraph.add_run()
        begin, instruction, separate, text, end = (OxmlElement('w:fldChar'), OxmlElement('w:instrText'),
                                                   OxmlElement('w:fldChar'), OxmlElement('w:t'), OxmlElement('w:fldChar'))
        begin.set(qn('w:fldCharType'), 'begin')
        instruction.set(qn('xml:space'), 'preserve')
        instruction.text = 'TOC \\o "1-3" \\h \\z \\u'
        separate.set(qn('w:fldCharType'), 'separate')
        text.text = 'Table of contents: run scripts/sprint2/refresh_report.ps1, or right-click here and choose Update Field.'
        end.set(qn('w:fldCharType'), 'end')
        for element in (begin, instruction, separate, text, end):
            run._r.append(element)
        # The field is filled in by scripts/sprint2/refresh_report.ps1 (Word automation). An
        # updateFields flag is deliberately not set: it makes Word open with a modal prompt.

    def page_break(self):
        self.doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)

    def teammate_placeholder(self, section):
        for name, services in (('Hasan Nasrallah', 'Services 1-3'), (JOSEPH, 'Services 7-9')):
            content = teammate_sections().get((name, section))
            if content is not None:
                # His function opens with the same level-2 heading this placeholder would write.
                with authored_by(name, TEAMMATE_SHOTS[name], drop_first_heading=True):
                    content(self)
                continue
            self.heading(f'{section} - {services} ({name})', 2)
            self.para(f'[{name} inserts the {section.lower()} evidence for {services} here.]', italic=True)


# --------------------------------------------------------------------------- teammate sections

def hasan():
    """Hasan Nasrallah's own section builder (Services 1-3), imported on first use.

    Importing it rebinds this module's ME and SHOTS - that is how it renders his sections under his
    own name - so both are put back here; authored_by() sets them again around each section.
    """
    global ME, SHOTS
    saved = (ME, SHOTS)
    try:
        from scripts.sprint2 import build_hasan_report
        return build_hasan_report
    finally:
        ME, SHOTS = saved


@contextmanager
def authored_by(name, shots, drop_first_heading=False, heading_shift=0):
    """Render a teammate's section into this report: their name on every caption they write, their
    screenshot folder, and their own level-1 heading dropped (this report already wrote the shared
    one) or demoted (their enhancement sits inside one of mine)."""
    global ME, SHOTS, _DROP_NEXT_H1, _HEADING_SHIFT
    saved = (ME, SHOTS, _DROP_NEXT_H1, _HEADING_SHIFT)
    ME, SHOTS, _DROP_NEXT_H1, _HEADING_SHIFT = name, shots, drop_first_heading, heading_shift
    try:
        yield
    finally:
        ME, SHOTS, _DROP_NEXT_H1, _HEADING_SHIFT = saved


def teammate_sections():
    """Which teammate section belongs in which placeholder of this report."""
    from scripts.sprint2 import build_joseph_report as j

    h = hasan()
    return {('Hasan Nasrallah', 'Sprint II overview'): h.overview,
            ('Hasan Nasrallah', 'PyBuilder and Makefile'): h.build_section,
            ('Hasan Nasrallah', 'Pytest'): h.testing_section,
            ('Hasan Nasrallah', 'Docker'): h.docker_section,
            ('Hasan Nasrallah', 'Profiling'): h.profiling_section,
            ('Hasan Nasrallah', 'HTTP status codes'): h.http_section,
            ('Hasan Nasrallah', 'Limitations and lessons learned'): h.limitations,
            (JOSEPH, 'Sprint II overview'): j.overview,
            (JOSEPH, 'PyBuilder and Makefile'): j.build_section,
            (JOSEPH, 'Pytest'): j.tests_section,
            (JOSEPH, 'Docker'): j.docker_section,
            (JOSEPH, 'Profiling'): j.profiling_section,
            (JOSEPH, 'HTTP status codes'): j.http_section,
            (JOSEPH, 'Limitations and lessons learned'): j.lessons_section}


def teammate_enhancement(r, number):
    """The teammates' own enhancement `number`, inside my enhancement section of the same number."""
    with authored_by('Hasan Nasrallah', TEAMMATE_SHOTS['Hasan Nasrallah'], heading_shift=2):
        getattr(hasan(), f'enhancement{number}')(r)
    from scripts.sprint2 import build_joseph_report as j

    with authored_by(JOSEPH, TEAMMATE_SHOTS[JOSEPH]):
        getattr(j, f'enhancement{number}')(r)


# --------------------------------------------------------------------------- content

def title_page(r):
    for _ in range(5):
        r.doc.add_paragraph()
    for text, size, bold in (('American University of Beirut - Faculty of Engineering and Architecture', 12, False),
                             ('EECE 435L Software Tools Lab', 13, False), ('Fall 2026-2027', 12, False), ('', 10, False),
                             ('Security Incident Detection and Response Management System', 22, True),
                             ('Final Project - Sprint II', 18, True),
                             ('Professional Engineering Enhancements', 14, False), ('', 10, False),
                             ('Hasan Nasrallah - Services 1-3', 12, False),
                             ('Mohamad Nasrallah - Services 4-6 (Threat Intelligence, Security Audit Logging, Security Reports)', 12, False),
                             ('Joseph Awaida - Services 7-9', 12, False), ('', 10, False),
                             (f'GitHub repository: {REPO_URL}', 10, False),
                             ('Sprint I baseline: tag sprint1-final; Sprint II work: branch sprint2', 10, False),
                             (f'Submitted {date(2026, 12, 4):%B} 2026', 10, False)):
        p = r.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run(text)
        run.font.size = Pt(size)
        run.bold = bold
    r.page_break()
    contents = r.doc.add_paragraph()
    run = contents.add_run('Table of Contents')
    run.bold = True
    run.font.size = Pt(16)
    run.font.color.rgb = RGBColor(0x1F, 0x3A, 0x5F)
    r.toc()
    r.page_break()


def overview(r):
    r.heading('3. Sprint II Overview', 1)
    r.heading(f'Sprint II overview - Services 4-6 ({ME})', 2)
    r.para('Sprint II takes the three services delivered in Sprint I (Service 4 Threat Intelligence, Service 5 '
           'Security Audit Logging and Service 6 Security Reports) and applies professional engineering practice to '
           'them without re-implementing their functionality. The work is on Git branch '
           'mohammad/sprint-2-services-4-6, created from the Sprint I tag sprint1-final, with one commit per '
           'engineering change so Sprint I remains identifiable and recoverable.')
    r.bullets([
        ('Build automation: ', 'a PyBuilder build.py and a Makefile in each service directory (services/<service>/) '
                               'that stage the service, install pinned dependencies, run its tests with coverage and '
                               'produce a wheel and source distribution.'),
        ('Automated testing: ', 'a dedicated Pytest suite per service with unit tests, fixtures, pytest.raises, '
                                'boundary values and every error status, running against a throwaway database.'),
        ('Containerization: ', 'one Dockerfile per service (non-root, health check, only the modules the service '
                               'imports), a Compose deployment on a private network with a persistent volume and '
                               'environment-based configuration.'),
        ('Profiling and optimization: ', 'cProfile, line_profiler, memory_profiler and coverage.py on a repeatable '
                                         'workload; three measured optimizations and one rejected experiment.'),
        ('HTTP status codes: ', 'one consistent error policy for 400, 401, 403, 404, 500 and 503 (plus 405, 409 and '
                                '429), demonstrated with Postman/Newman.'),
        ('Professional enhancements: ', 'Circuit Breaker Pattern (Service 6), Rate Limiting and Throttling '
                                        '(Services 5 and 6) and Database Indexing (Services 4 and 5).'),
    ])
    r.teammate_placeholder('Sprint II overview')


def build_section(r):
    r.heading('4. Automated Build: PyBuilder and Makefile', 1)
    r.heading(f'Design - Services 4-6 ({ME})', 2)
    r.para('All nine services import one shared app package (authentication, database access, models), so the '
           'service code cannot be split into nine copies without duplicating that runtime. Each service therefore '
           'has its own build directory - services/threat_intelligence, services/audit_logging and '
           'services/security_reports - and its PyBuilder build stages exactly the modules that service imports '
           'from app/ into src/main/python/app (a generated, git-ignored folder). The shared package stays the single '
           'source of truth and each distribution contains only one service.')
    r.table([['PyBuilder element', 'Purpose'],
             ['use_plugin("python.core")', 'Lifecycle tasks: clean, prepare, compile_sources, run_unit_tests, package, publish.'],
             ['use_plugin("python.install_dependencies")', 'Creates target/venv/build and target/venv/test and installs requirements.txt (runtime) and requirements-dev.txt (pytest, pytest-cov, httpx).'],
             ['use_plugin("python.distutils")', 'Generates setup.py and builds the wheel and sdist in target/dist, then runs twine check.'],
             ['name, version, summary, authors, license, url, requires_python', 'Project metadata written into the distribution.'],
             ['@init initialize()', 'Stages the modules, sets the source directory, declares dependencies, includes the SQL schema files as package data.'],
             ['@after("run_unit_tests") run_pytest()', 'Runs the service\'s Pytest suite with branch coverage inside the build venv; writes pytest.xml, pytest.log and coverage.xml to target/reports and fails the build on any failing test.'],
             ['default_task', 'clean, run_unit_tests, publish: a bare "pyb" performs the whole build.']], widths=[5.5, 11.5])
    r.table([['Makefile target', 'What it does'],
             ['make help', 'Lists the targets (read from the Makefile header).'],
             ['make install', 'pip installs runtime, build and profiling requirements into the project venv.'],
             ['make build', 'Runs pyb: clean, stage, install dependencies, pytest + coverage, package, publish.'],
             ['make test', 'Runs the service\'s Pytest suite verbosely.'],
             ['make coverage', 'Pytest with line and branch coverage, terminal report and HTML report in htmlcov/.'],
             ['make profile', 'Runs scripts/sprint2/profile_services.py for this service (cProfile, line_profiler, memory_profiler).'],
             ['make package', 'Builds the wheel and sdist without running the tests.'],
             ['make run', 'Serves the service locally with uvicorn on its documented port.'],
             ['make docker-build / docker-run', 'Builds the service image and runs one container (host 1800x -> container 800x).'],
             ['make clean', 'Removes target/, src/, htmlcov/ and coverage data.']], widths=[4.5, 12.5])
    for key, (number, title, folder, _, port, _) in SERVICES.items():
        label = f'{number} ({title})'
        tests = junit(folder)
        r.heading(f'{number} {title} - build evidence ({ME})', 2)
        r.file(f'{folder}/build.py', 13, 32, title=f'{folder}/build.py (metadata and staged modules)')
        r.shot(f'{key}-01-make-help', label, 'Req. 1 PyBuilder and Makefile', 'make help lists the Makefile targets',
               f'The command was run from {folder}. Every target in the table above is available and documented; '
               f'make run serves the service on port {port}.')
        summary = (f'{tests["passed"]} passed, {tests["failed"]} failed, {tests["skipped"]} skipped' if tests else 'see figure')
        r.shot(f'{key}-02-make-build', label, 'Req. 1 PyBuilder and Makefile', 'make build runs the full PyBuilder lifecycle',
               f'make build invokes pyb. The log shows the modules being staged from app/, the build and test virtual '
               f'environments being created with the pinned dependencies, the Pytest suite running inside the build '
               f'environment ({summary}) with the per-file coverage table, the wheel and sdist being built and twine '
               f'check passing, and BUILD SUCCESSFUL with the duration of every task.')
        r.shot(f'{key}-03-build-artifacts', label, 'Req. 1 PyBuilder and Makefile', 'generated files: wheel, sdist and reports',
               'Contents of the generated files. The wheel lists exactly the modules this service needs plus the four '
               'SQL schema files and the dist-info metadata - none of the other services\' modules are packaged. '
               'target/reports holds pytest.xml (JUnit), pytest.log and coverage.xml written by the build.')
        r.shot(f'{key}-04-make-clean', label, 'Req. 1 PyBuilder and Makefile', 'make clean removes generated output',
               'After make clean only the committed files remain (build.py, Makefile, Dockerfile, requirements files, '
               'conftest.py, pytest.ini and tests/), so builds are repeatable from a clean state.')
    r.para('Limitations: the first build of each service spends most of its time creating PyBuilder\'s virtual '
           'environments and downloading packages; later builds reuse the pip cache. The Makefile detects Windows '
           'through $(OS) and uses .venv/Scripts on Windows and .venv/bin elsewhere.', italic=True)
    r.teammate_placeholder('PyBuilder and Makefile')


TEST_NOTES = {
    's4': [('Validation rules (unit): ', 'parametrized tests of validate_threat_value for canonical IPv4/IPv6, domains '
                                         'and hashes, and pytest.raises(ValueError) for invalid values.'),
           ('Boundaries: ', 'hash lengths 31/32/33 and 127/128/129 characters, domain labels of 63 and 64 characters, '
                            'pagination limit 0, 1, 500 and 501.'),
           ('Request models: ', 'pytest.raises(ValidationError) for unknown fields, blank text and empty updates.'),
           ('Business rules: ', 'canonical duplicates rejected with 409, type/value immutable, search filters combine '
                                'with AND, exact matching finds an indicator in any spelling.'),
           ('Errors: ', '400 (invalid fields, missing fields, malformed JSON), 401, 403, 404 (record and route), 405, '
                        '409, 500 without leaking internals, 503 for a locked database and 500 for a programming error.')],
    's5': [('Model and limiter rules (unit): ', 'LogCreate validation with pytest.raises, the N/S rate limit parser, '
                                                'and the sliding window with a controllable clock (no sleeping).'),
           ('Business rules: ', 'exactly one row per log, idempotent replay returns the original, a reused key with a '
                                'different payload is 409, audit rows and tombstones are immutable at database level.'),
           ('Boundaries: ', 'inclusive date ranges at 00:00:00 and 23:59:59, impossible dates, inverted ranges, '
                            'search pagination limits 0/1/500/501.'),
           ('Errors and rate limiting: ', '400/401/403/404/409/429/500/503, denials recorded in the audit log, '
                                          'budgets per user, rejected callers do not consume budget.')],
    's6': [('Circuit breaker (unit): ', 'closed -> open after consecutive failures only, one half-open trial, a failed '
                                        'trial re-opens for a full period, invalid configuration rejected.'),
           ('Source collection (unit): ', 'pagination followed, 5xx and timeouts count as failures, 4xx and bad bodies '
                                          'do not trip the breaker.'),
           ('Reports (API): ', 'figures computed from simulated sources (httpx.MockTransport), activity uses the '
                               'statistics aggregate, fallback to the database aggregate.'),
           ('Errors: ', '401/403/404/429/500, 503 when the fallback is disabled or fails, Retry-After derived from the '
                        'open circuit.')],
}


def testing_section(r):
    r.heading('5. Automated Testing with Pytest', 1)
    r.heading(f'Strategy - Services 4-6 ({ME})', 2)
    r.para('Each service has its own suite in services/<service>/tests, run from the service directory with its own '
           'pytest.ini. The shared fixtures in services/testing_support.py give every test a fresh SQLite file under '
           'pytest\'s tmp_path with one user per role and fixed tokens, and reset the circuit breakers and rate limit '
           'counters - the demonstration database in data/ is never opened, so tests cannot corrupt demo data. API '
           'tests use FastAPI\'s TestClient; Service 6\'s upstream services are simulated with httpx.MockTransport so '
           'every failure mode is deterministic and no sockets are opened. Sprint I\'s integration suite '
           '(tests/test_mohammad_services.py) is kept and still passes.')
    rows = [['Service', 'Tests', 'Passed', 'Failed', 'Skipped', 'Line coverage', 'Branch coverage']]
    for key, (number, title, folder, *_rest) in SERVICES.items():
        t, c = junit(folder), coverage(folder)
        rows.append([f'{number} {title}', t['total'] if t else '-', t['passed'] if t else '-', t['failed'] if t else '-',
                     t['skipped'] if t else '-', f'{c["line"]:.0f}%' if c else '-', f'{c["branch"]:.0f}%' if c else '-'])
    r.table(rows, widths=[5, 1.5, 1.6, 1.6, 1.6, 2.6, 2.8])
    for key, (number, title, folder, *_rest) in SERVICES.items():
        label = f'{number} ({title})'
        r.heading(f'{number} {title} - tests ({ME})', 2)
        r.bullets(TEST_NOTES[key])
        r.para(f'Command (from {folder}): make test   (equivalent to: python -m pytest -v)', italic=True)
        r.shot(f'{key}-05-pytest-verbose-top', label, 'Req. 2 Pytest', 'test names and results (first page)',
               'Verbose output: each line is one test with its parameters, e.g. the boundary values; PASSED for every '
               'case. The suite runs against the controlled test configuration described above.')
        r.shot(f'{key}-06-make-test', label, 'Req. 2 Pytest', 'make test - final results and totals',
               'End of the same run with the totals line (passed / failed / skipped). The only warning is a '
               'deprecation notice from Starlette\'s TestClient, unrelated to the service code.')
        r.shot(f'{key}-07-make-coverage', label, 'Req. 2 Pytest / Req. 4 coverage', 'make coverage - line and branch coverage',
               'pytest-cov with branch coverage over the service\'s own modules; the Missing column lists the lines no '
               'test executes (mostly defensive branches such as the fault-injection route, which is only registered '
               'when ENABLE_FAULT_INJECTION is set).')
    r.teammate_placeholder('Pytest')


def docker_section(r):
    r.heading('6. Docker and Containerization', 1)
    r.heading(f'Deployment design - Services 4-6 ({ME})', 2)
    r.bullets([
        ('Images: ', 'python:3.11-slim; dependencies installed in their own layer before the code (better caching); '
                     'only the modules the service imports are copied; runs as an unprivileged user (uid 10001); '
                     'HEALTHCHECK calls the service\'s /health route.'),
        ('Ports: ', 'containers listen on the documented ports 8004/8005/8006; Compose maps them to distinct host ports '
                    '18004/18005/18006 (overridable) so they never collide with services started locally on 8000-8009.'),
        ('Network: ', 'a private bridge network mohammad-security-net; containers reach each other by service name '
                      '(Docker DNS), e.g. Service 6 calls http://threat-intelligence:8004.'),
        ('Storage: ', 'the SQLite database lives on the named volume mohammad-security-data mounted at /srv/data, so '
                      'it survives container removal and is shared by the services as in Sprint I.'),
        ('Configuration and secrets: ', 'all settings are environment variables with safe defaults (docker-compose.yml, '
                                        '.env.example). No credential is in an image or in Git: demo passwords are '
                                        'generated by the seed job and stored only as PBKDF2 hashes.'),
        ('Dependencies: ', 'Service 1 (identity: login and sessions) is required by all three services and is part of '
                           'the stack; Services 2, 3 and 7 are optional report sources under the "team" profile.'),
    ])
    r.file('services/threat_intelligence/Dockerfile', 3, None, title='services/threat_intelligence/Dockerfile '
           '(Services 5 and 6 differ only in port, module list and requirements)')
    r.shot('dk-11-compose-config', 'Services 4-6', 'Req. 3 Docker', 'docker-compose.yml service definitions',
           'The Compose file: identity dependency, the three services with their build contexts, environment, '
           'distinct host ports, health-based start ordering, the shared volume and the private network.')
    r.shot('dk-01-compose-build', 'Service 4 (Threat Intelligence)', 'Req. 3 Docker', 'docker compose build - image build output',
           'BuildKit output for the image: base image, dependency layer, user creation, copying the service modules and '
           'exporting the image. Unchanged layers are reused from cache.')
    for key, (number, title, folder, *_rest) in SERVICES.items():
        r.shot(f'{key}-08-make-docker-build', f'{number} ({title})', 'Req. 3 Docker',
               'make docker-build - per-service image build', f'The service\'s own Makefile target builds '
               f'mohammad/{folder.split("/")[1].replace("_", "-")}:2.0.0 from the repository root context.')
    r.shot('dk-02-images', 'Services 4-6', 'Req. 3 Docker', 'docker images - the built images',
           'The three service images and the dependency image, with tags, IDs and sizes.')
    r.shot('dk-03-up-and-ps', 'Services 4-6', 'Req. 3 Docker', 'docker compose up -d and ps - container status and port mapping',
           'All containers running and healthy (the health check passed); the PORTS column shows 0.0.0.0:18004->8004, '
           '18005->8005 and 18006->8006, while the teammates\' source services are reachable only inside the network.')
    r.shot('dk-04-network', 'Services 4-6', 'Req. 3 Docker', 'Docker network and container-to-container call',
           'Every container is attached to mohammad-security-net with its own address; the last line is a request made '
           'from inside the security-reports container to http://threat-intelligence:8004 by service name.')
    r.shot('dk-05-volume', 'Services 4-6', 'Req. 3 Docker', 'persistent named volume',
           'The named volume and its mount point; inside the container /srv/data holds security.sqlite3 owned by the '
           'unprivileged service user.')
    r.shot('dk-06-ports', 'Services 4-6', 'Req. 3 Docker', 'port mapping verified from the host',
           'Each service answers its health route on its host port, and docker compose port shows the mapping for '
           'each container port.')
    r.shot('dk-07-environment', 'Service 6 (Security Reports)', 'Req. 3 Docker', 'environment configuration without secrets',
           'Runtime configuration comes from Compose environment variables (source URLs by service name, circuit '
           'breaker, rate limit, timeouts). The image itself only defines non-sensitive defaults (Image Env line).')
    r.shot('dk-08-logs', 'Services 4-6', 'Req. 3 Docker', 'docker compose logs',
           'Container logs: Uvicorn start-up, health checks and real requests with their status codes.')
    r.shot('dk-09-stop-restart', 'Services 4-6', 'Req. 3 Docker', 'stopping, starting and restarting containers',
           'audit-logging stopped (Exited), started again and healthy; threat-intelligence restarted. restart: '
           'unless-stopped also restarts containers after a crash.')
    r.shot('dk-10-persistence', 'Service 4 (Threat Intelligence)', 'Req. 3 Docker', 'data survives container removal',
           'The threat count is read, the container is removed and recreated, and the same count is read back: the '
           'data is on the volume, not in the disposable container filesystem.')
    r.teammate_placeholder('Docker')


PROFILE_TEXT = {
    'threats': ('search', 'Service 4 search returned every matching indicator: one severity matched about 1,250 of the '
                          '5,000 rows, all converted to dicts, validated by the response model and serialized on every '
                          'call. Fix: search takes the same limit (default 100, max 500) and offset as GET /threats.'),
    'logs': ('search', 'Service 5 search had the same unbounded result set over 50,000 audit records; materializing and '
                       'validating the rows dominated both CPU time and memory. Fix: paginated search (limit/offset, '
                       'newest first).'),
    'reports': ('activity', 'Service 6\'s activity report downloaded every audit record page by page over HTTP only to '
                            'count them by action. Fix: Service 5 exposes GET /logs/statistics (one SQL GROUP BY) and '
                            'Service 6 calls it through the same circuit breaker, falling back to the same aggregate in '
                            'the database.'),
}


def profiling_section(r):
    r.heading('7. Performance, Memory and Coverage Profiling', 1)
    r.heading(f'Method - Services 4-6 ({ME})', 2)
    env = profile('threats', 'after')['environment']
    r.para('scripts/sprint2/profile_services.py drives each service\'s real FastAPI application with a fixed workload '
           f'on a fresh database seeded deterministically (seed {env["seed"]}: {env["threat_rows"]:,} threat indicators, '
           f'{env["audit_rows"]:,} audit records). The workload is: Service 4 - 150 creates, 60 list pages, 160 searches, '
           '100 reads, 50 updates; Service 5 - 150 ingestions (with idempotent replays), 160 searches, 60 per-user reads, '
           '30 list pages, 100 reads; Service 6 - 24 reports (each of the six types four times) collected over HTTP '
           'from the real source applications. Each measurement follows a warm-up run.')
    r.bullets([('CPU (cProfile): ', 'function-level time, sorted by internal and cumulative time.'),
               ('Line (line_profiler): ', 'per-line time inside the service\'s own endpoint functions.'),
               ('Memory (memory_profiler): ', 'peak process memory during the workload and per-line increments.'),
               ('Coverage (coverage.py via pytest-cov): ', 'see Section 5.'),
               ('Wall clock: ', 'median of five repetitions of the identical workload.')])
    r.para(f'Environment: Python {env["python"]}, {env["platform"]}, {env["logical_cpus"]} logical CPUs, '
           f'{env["memory_gib"]} GiB RAM. cProfile and line_profiler only observe the thread they run in, so the '
           'harness runs the service under test on the main thread (httpx.ASGITransport, run_in_threadpool replaced by '
           'a direct call); Service 6\'s source services run in their own threads like remote services, so their time '
           'appears as waiting (_thread.lock.acquire).', italic=True)
    rows = [['Service', 'Optimization', 'Workload median before', 'after', 'Change', 'Hot function before -> after',
             'Peak memory before -> after']]
    for service, (function, _) in PROFILE_TEXT.items():
        b, a = profile(service, 'before'), profile(service, 'after')
        fb, fa = function_seconds(service, 'before', function), function_seconds(service, 'after', function)
        tb, ta = b['workload_seconds']['median'], a['workload_seconds']['median']
        rows.append([service, {'threats': 'paginated search', 'logs': 'paginated search', 'reports': 'source-side aggregation'}[service],
                     f'{tb:.2f} s', f'{ta:.2f} s', f'{(ta - tb) / tb * 100:+.0f}%', f'{function}(): {fb:.2f} s -> {fa:.2f} s',
                     f'{b["memory_mib"]["peak"]:.1f} -> {a["memory_mib"]["peak"]:.1f} MiB'])
    r.table(rows, widths=[1.8, 3, 2.3, 1.6, 1.5, 3.8, 3.4], size=8)
    for key, (number, title, folder, service, *_rest) in SERVICES.items():
        function, finding = PROFILE_TEXT[service]
        label = f'{number} ({title})'
        before_line = hot_line(service, 'before', function)
        r.heading(f'{number} {title} - profiling and optimization ({ME})', 2)
        r.para(finding, bold_prefix='Finding and fix: ')
        if before_line:
            r.para(f'line_profiler before the fix: line {before_line[0]} of {function}() took {before_line[1]:.1f}% of the '
                   f'function\'s time: {before_line[2]}', italic=True)
        r.shot(f'{key}-09-make-profile', label, 'Req. 4 Profiling', 'make profile - repeatable profiling run',
               'make profile runs the harness for this service: five timed repetitions plus the cProfile, line_profiler '
               'and memory_profiler passes; the summary line gives the median time and peak memory, and the reports '
               'are written to evidence/sprint2/profiling/<service>/current.')
        r.shot(f'{key}-10-cprofile-before', label, 'Req. 4 CPU profiling', 'cProfile before the optimization (sorted by tottime)',
               'Functions consuming the most internal time before the change.')
        line_file = PROFILES / service / 'before' / 'line_profile.txt'
        r.para('line_profiler output before the optimization (excerpt of the generated file):', italic=True)
        r.code(line_excerpt(line_file, function), size=6.5)
        r.para('memory_profiler output before the optimization (excerpt):', italic=True)
        r.code(memory_excerpt(PROFILES / service / 'before' / 'memory_profile.txt'), size=6.5)
        r.shot(f'{key}-11-cprofile-after', label, 'Req. 4 CPU profiling', 'cProfile after the optimization',
               'The same workload after the change.')
        r.para('line_profiler output after the optimization (excerpt):', italic=True)
        r.code(line_excerpt(PROFILES / service / 'after' / 'line_profile.txt', function), size=6.5)
        r.shot(f'{key}-14-compare', label, 'Req. 4 Before-and-after comparison', 'measurements compared',
               'compare_profiles.py reads both summaries: the five wall-clock runs before and after, the hot function\'s '
               'line-profiled time, peak memory and the top internal-time entries. The improvement is claimed only '
               'where the measurements show it.')
    r.heading(f'Rejected experiment: write-ahead logging for Service 4 writes ({ME})', 2)
    rejected = json.loads((PROFILES / 'threats' / 'after-wal-rejected' / 'summary.json').read_text())
    r.para('The first candidate for Service 4 was SQLite write-ahead logging, because line_profiler showed most of '
           'update() spent in committing. Measured on the same workload the median went from '
           f'{profile("threats", "before")["workload_seconds"]["median"]:.2f} s to '
           f'{rejected["workload_seconds"]["median"]:.2f} s - slower - because every request opens and closes its own '
           'connection and WAL checkpoints when the last connection closes. The change was reverted and the result is '
           'kept in evidence/sprint2/profiling/threats/after-wal-rejected as a negative result.')
    r.para('Limitations: timings come from one laptop with background load, so runs vary by roughly 10-15% (all five '
           'runs are reported); the Service 4 gain (-12%) is within that spread for the whole workload, while its '
           'search() function time halves. The profiling database is SQLite on a local disk; with a networked database '
           'the pagination gains would be larger. Profiling was run with an earlier index set that also contained the '
           f'four indexes later rejected in Section 11; their measured effect on these paginated queries was {rejected_range()}.',
           italic=True)
    r.teammate_placeholder('Profiling')


def line_excerpt(path, function, rows=14):
    text = path.read_text(encoding='utf-8')
    for block in text.split('Total time:')[1:]:
        if re.search(rf'Function: {function} at line', block):
            lines = ('Total time:' + block).splitlines()
            table = [l for l in lines if re.match(r'\s*\d+\s+\d+\s+[\d.]+', l)]
            head = [l for l in lines[:8] if l.strip()]
            top = sorted(table, key=lambda l: -float(l.split()[4]))[:rows]
            top.sort(key=lambda l: int(l.split()[0]))
            return '\n'.join(head + ['  (lines with recorded time, highest first by % time)'] + top)
    return '(function not profiled)'


def memory_excerpt(path, rows=8):
    lines = [l for l in path.read_text(encoding='utf-8').splitlines() if 'MiB' in l or l.startswith(('Line #', 'Filename'))]
    return '\n'.join(lines[:rows + 2])


STATUS_ROWS = [['Code', 'Meaning in Services 4-6', 'Example'],
               ['400 Bad Request', 'The request itself is wrong: schema validation, malformed JSON, bad query values, or '
                                   'a business rule on the input.', 'Invalid IP and severity; truncated JSON; 30 February; '
                                                                     'log referencing an unknown user'],
               ['401 Unauthorized', 'No bearer token, or an invalid/expired one. WWW-Authenticate: Bearer is returned.',
                'Missing or forged token'],
               ['403 Forbidden', 'Valid user, but the role does not permit the operation. The denial is audit-logged.',
                'Analyst adding an indicator; employee searching logs'],
               ['404 Not Found', 'The record or the route does not exist.', 'Threat 999999; unknown report type'],
               ['409 Conflict', 'Kept from Sprint I: duplicate indicator; idempotency key reused with another payload.',
                'Same IP indicator posted twice'],
               ['429 Too Many Requests', 'Rate limit exceeded (Section 10); Retry-After and X-RateLimit-* headers.',
                '11th report within a minute'],
               ['500 Internal Server Error', 'Anything unexpected. Generic message and request_id only; the traceback is '
                                             'logged server-side.', 'Injected RuntimeError'],
               ['503 Service Unavailable', 'A required dependency is temporarily unavailable: database locked/unopenable, '
                                           'or a report source down with no fallback. Retry-After is returned.',
                'Database held by an exclusive lock; Service 4 stopped']]


def http_section(r):
    r.heading('8. HTTP Status Codes and Error Handling', 1)
    r.heading(f'Error policy - Services 4-6 ({ME})', 2)
    r.para('app/errors.py installs one error policy on the three applications (and only on them, so the teammates\' '
           'services are unchanged). Every error has the same JSON body: status, code, error (reason phrase), message, '
           'path and request_id, plus errors[] for validation failures and dependency for 503. Each response also '
           'carries an X-Request-ID header; a client-supplied X-Request-ID is reused if it is safe.')
    r.table(STATUS_ROWS, widths=[3.2, 8.3, 5.5], size=8)
    r.para('How unexpected errors stay private: the catch-all handler logs the exception type, path, request id and '
           'full traceback to the server log and returns only "An unexpected error occurred. Quote the request_id when '
           'reporting it." SQLite OperationalError is classified: lock/open/I-O errors become 503 with Retry-After, any '
           'other (for example a typo in SQL) is a programming error and becomes the generic 500. Tests assert that '
           'exception text, SQL, file paths and "Traceback" never appear in a response. 500 is demonstrated with an '
           'opt-in, administrator-only fault route that only exists when ENABLE_FAULT_INJECTION=true.')
    r.para('Demonstration: the Sprint II Postman collection (postman/Mohammad-Sprint2-Services-4-5-6.postman_collection.json) '
           'is run against the Docker deployment with Newman, Postman\'s command-line runner. A collection-level script '
           'prints every request (method, URL, body), the status and the response body; each request also asserts the '
           'status code, the error body shape and that no internals leak. Login responses are not printed because '
           'they contain tokens. Full run: 45 requests, 92 assertions, 0 failures.', italic=True)
    shots = [('http-s4-201-200', 'Service 4 (Threat Intelligence)', '201 Created and 200 OK',
              'A valid indicator is created (201) and read back (200): the success baseline the errors are compared with.'),
             ('http-s4-400-invalid-fields', 'Service 4 (Threat Intelligence)', '400 invalid field values',
              'The body has an invalid IP and an unknown severity. The response is 400 and errors[] names the severity field '
              'with the allowed values; the indicator-format check runs only once every field has a valid type, so the IP '
              'would be reported next (unit-tested in test_invalid_indicator_values_raise). The request was authenticated '
              'and authorized - only its content is wrong, so the client must fix the input.'),
             ('http-s4-400-missing-fields', 'Service 4 (Threat Intelligence)', '400 missing required fields',
              'Only threat_type sent: one error entry per missing field.'),
             ('http-s4-400-malformed-json', 'Service 4 (Threat Intelligence)', '400 malformed JSON',
              'Truncated JSON cannot be parsed: 400 "Malformed JSON request body".'),
             ('http-s4-401', 'Service 4 (Threat Intelligence)', '401 missing and invalid token',
              'Without credentials, or with a forged token, the caller is not authenticated: 401 - the difference from '
              '403 is that the server does not know who is calling.'),
             ('http-s4-403', 'Service 4 (Threat Intelligence)', '403 role not permitted',
              'Analyst and employee are authenticated but their roles do not allow these operations: 403.'),
             ('http-s4-404', 'Service 4 (Threat Intelligence)', '404 missing record and unknown route',
              'Authorized request for a resource that does not exist: 404 for an unknown id and for an unknown path, '
              'with the same body shape.'),
             ('http-s4-409', 'Service 4 (Threat Intelligence)', '409 duplicate indicator',
              'The same indicator posted twice: the database uniqueness constraint answers 409.'),
             ('http-s5-201-200-idempotent', 'Service 5 (Security Audit Logging)', '201 and idempotent 200',
              'First delivery 201; the retry with the same Idempotency-Key returns 200 and the same id, no duplicate.'),
             ('http-s5-400-unknown-user', 'Service 5 (Security Audit Logging)', '400 unknown referenced user',
              'A business rule on the input: the log references a user that does not exist.'),
             ('http-s5-400-dates', 'Service 5 (Security Audit Logging)', '400 invalid dates',
              '30 February and an inverted range are rejected with explanatory messages.'),
             ('http-s5-401-403', 'Service 5 (Security Audit Logging)', '401 and 403',
              'Missing token (401); employee search and analyst list-all are forbidden (403).'),
             ('http-s5-404-409', 'Service 5 (Security Audit Logging)', '404 and 409',
              'Unknown log id (404); reusing an Idempotency-Key with another payload (409).'),
             ('http-s6-200', 'Service 6 (Security Reports)', '200 summary report',
              'A report built from the source services; each source shows its origin and circuit state.'),
             ('http-s6-401-403-404', 'Service 6 (Security Reports)', '401, 403 and 404',
              'No token (401), analyst (403) and an unknown report type (404).'),
             ('http-500-s4', 'Service 4 (Threat Intelligence)', '500 unexpected error',
              'An injected RuntimeError whose message contains a file path: the client receives only the generic '
              'message and request_id.'),
             ('http-500-s5', 'Service 5 (Security Audit Logging)', '500 unexpected error', 'Same policy in Service 5.'),
             ('http-500-s6', 'Service 6 (Security Reports)', '500 unexpected error', 'Same policy in Service 6.'),
             ('http-500-server-log', 'Service 4 (Threat Intelligence)', '500 server-side diagnostics',
              'The container log holds the full detail correlated by request_id - visible to operators, never to clients.'),
             ('http-503-database-locked', 'Services 4 and 5', '503 database unavailable',
              'After login, hold_database_lock.py takes an exclusive lock on the shared database inside the container. '
              'Writes to Services 4 and 5 wait DATABASE_BUSY_TIMEOUT (3 s) and answer 503 with Retry-After: 5 and '
              'dependency "database" instead of hanging; once the lock is released writes succeed again.'),
             ('http-503-s6-source-down', 'Service 6 (Security Reports)', '503 report source unavailable',
              'threat-intelligence stopped and REPORT_DATABASE_FALLBACK=false: the threat report cannot be produced, so '
              'Service 6 answers 503 naming the dependency, with Retry-After.')]
    for name, service, operation, explanation in shots:
        r.shot(name, service, 'Req. 5 HTTP status codes', operation, explanation, width=16.5)
    r.para('400 vs 401 vs 403 vs 404 vs 500 vs 503: 400 - the client sent a bad request; 401 - the client is not '
           'authenticated; 403 - authenticated but not allowed; 404 - allowed, but the thing does not exist; 500 - the '
           'request was fine but the server failed unexpectedly; 503 - the request was fine and the service is healthy, '
           'but a dependency it needs is temporarily unavailable, so retrying later can succeed.')
    r.teammate_placeholder('HTTP status codes')


def enhancements(r):
    r.heading('9. Professional Enhancement 1 - Circuit Breaker Pattern', 1)
    r.para(f'Owner: {ME}. Target: Service 6 Security Reports (its calls to Services 1, 2, 3, 4, 5 and 7).', bold_prefix='')
    r.heading('Design', 2)
    r.para('Without a breaker, a source that is down costs every report a full connection attempt or timeout per page. '
           'app/circuit.py implements one breaker per source with three states:')
    r.bullets([('closed: ', 'calls pass; consecutive failures (connection errors, timeouts, 5xx) are counted; '
                            'CIRCUIT_FAILURE_THRESHOLD in a row (default 3) open the circuit. A success resets the count. '
                            '4xx answers and malformed bodies mean the service is up, so they do not count.'),
               ('open: ', 'the call is not attempted; the report immediately uses the fallback (a read of the shared '
                          'database), or answers 503 with Retry-After when no fallback is possible.'),
               ('half_open: ', 'after CIRCUIT_RECOVERY_SECONDS (default 30) exactly one trial call is let through; '
                               'success closes the circuit, failure re-opens it for a full period.')])
    r.para('Every report lists each source with origin (api/database) and circuit state; GET /reports/circuits shows '
           'all breakers with failures, retry time, last error and recent transitions. Source timeouts are '
           'REPORT_SOURCE_TIMEOUT (2 s in Docker).')
    r.heading('Demonstration', 2)
    r.shot('cb-01-closed-to-open', 'Service 6 (Security Reports)', 'Enhancement 1 Circuit breaker', 'closed -> open',
           'Service 4 is stopped with docker compose. Requests 1-3 still try the API, fail and fall back to the database '
           '(circuit still closed, each paying the failed connection). The third consecutive failure opens the circuit; '
           'requests 4 and 5 skip the call entirely ("circuit open") and are answered faster. The status endpoint shows '
           'state=open, 3/3 failures, the seconds until the next trial and the closed -> open transition.')
    r.shot('cb-02-half-open-to-closed', 'Service 6 (Security Reports)', 'Enhancement 1 Circuit breaker',
           'recovery: open -> half_open -> closed',
           'Service 4 is started again but the circuit stays open until the recovery timeout elapses. The next request '
           'is the half-open trial; it succeeds, the circuit closes and the report is served from the API again. The '
           'transitions list records open -> half_open -> closed.')
    r.shot('cb-03-service-log', 'Service 6 (Security Reports)', 'Enhancement 1 Circuit breaker', 'service log during the demonstration',
           'Uvicorn access log of the security-reports container for the requests above.')
    r.shot('http-503-s6-source-down', 'Service 6 (Security Reports)', 'Enhancement 1 Circuit breaker', 'no-fallback mode (503)',
           'With REPORT_DATABASE_FALLBACK=false a report whose source is down fails fast with 503 and Retry-After '
           'derived from the open circuit, instead of serving data from another service\'s tables.')
    r.shot('cb-04-unit-tests', 'Service 6 (Security Reports)', 'Enhancement 1 Circuit breaker', 'automated tests of the state machine',
           'The breaker\'s state transitions are verified with a fake clock, and through the API with simulated sources.')
    r.para('Limitations: breaker state is per process (each replica learns independently, which is acceptable for a '
           'breaker); the database fallback couples Service 6 to the other services\' tables and can be disabled.',
           italic=True)
    r.heading('Other students\' Enhancement 1', 2)
    teammate_enhancement(r, 1)

    r.heading('10. Professional Enhancement 2 - Rate Limiting and Throttling', 1)
    r.para(f'Owner: {ME}. Targets: Service 6 report generation; Service 5 log ingestion (POST /logs) and log search.')
    r.heading('Design', 2)
    r.bullets([('Why these endpoints: ', 'a report fans out to six services and reads all their pages (the most '
                                         'resource-intensive operation); ingestion could be flooded by a misbehaving '
                                         'integration; search scans the audit table.'),
               ('Algorithm: ', 'sliding window per authenticated user (app/ratelimit.py): at most N requests in any '
                               'rolling S seconds. Keys are user ids, not IPs, because every protected route is '
                               'authenticated and several users may share an address.'),
               ('Configuration: ', 'REPORT_RATE_LIMIT (default 10/60), LOG_INGEST_RATE_LIMIT (120/60), '
                                   'LOG_SEARCH_RATE_LIMIT (30/60) in N/S form; invalid values fail at start-up.'),
               ('Responses: ', 'every protected response carries X-RateLimit-Limit/Remaining/Reset; a rejected request '
                               'gets 429 with Retry-After. Authorization runs first, so 401/403 callers never consume '
                               'a budget; GET /reports/circuits is not limited so operators can always inspect.')])
    r.heading('Demonstration', 2)
    r.shot('rl-01-report-budget-default', 'Service 6 (Security Reports)', 'Enhancement 2 Rate limiting',
           'permitted requests then 429 (default 10 per 60 s)',
           'The Postman request repeats itself as the auditor: requests 1-10 are permitted with X-RateLimit-Remaining '
           'counting down, the 11th receives 429 with Retry-After; the administrator, with a separate budget, is still '
           'served.')
    r.shot('rl-02-configured-limit', 'Service 6 (Security Reports)', 'Enhancement 2 Rate limiting', 'configurable limit (3 per 30 s)',
           'The same image restarted with REPORT_RATE_LIMIT=3/30 (no rebuild): 429 now arrives after 3 requests.')
    r.shot('rl-03-unit-tests', 'Services 5 and 6', 'Enhancement 2 Rate limiting', 'automated tests',
           'Sliding-window behaviour with a fake clock, per-user budgets, refill after the window, rejected callers not '
           'consuming budget, and 429 responses for ingestion, search and reports.')
    r.para('Limitations: counters are in process memory, so each replica enforces its own budget; a shared store such '
           'as Redis would be needed for one global budget across horizontally scaled instances.', italic=True)
    r.heading('Other students\' Enhancement 2', 2)
    teammate_enhancement(r, 2)

    r.heading('11. Professional Enhancement 3 - Database Indexing', 1)
    r.para(f'Owner: {ME}. Targets: Service 4 (threats table) and Service 5 (audit_logs table).')
    bench = json.loads(Path('evidence/sprint2/indexing/benchmark.json').read_text())
    r.heading('Design and justification', 2)
    r.para('Sprint I already had composite indexes threat_filters(threat_type, severity, source) and '
           'audit_log_filters(user_id, severity, related_service); SQLite uses a composite index only through its '
           'leftmost column, so searches without a type or user scanned the table. Seven candidate indexes were '
           f'measured one at a time on {bench["threat_rows"]:,} indicators and {bench["audit_rows"]:,} audit records '
           f'(EXPLAIN QUERY PLAN with and without, median of {bench["runs"]} runs). A candidate is adopted only if it '
           f'makes its query at least {bench["adopt_at_speedup"]}x faster.')
    rows = [['Index', 'Query (as issued by the service)', 'Plan without', 'Plan with', 'Without', 'With', 'Speed-up', 'Decision']]
    for result in bench['results']:
        rows.append([result['index'], result['endpoint'], result['before']['plan'].split(' | ')[0],
                     result['after']['plan'].split(' | ')[0].replace('SEARCH ', ''), f'{result["before"]["median_ms"]:.2f} ms',
                     f'{result["after"]["median_ms"]:.2f} ms', f'{result["speedup"]}x', result['decision']])
    r.table(rows, widths=[3.0, 3.6, 1.6, 3.4, 1.4, 1.4, 1.3, 1.5], size=7)
    r.bullets([('Adopted: ', 'threats_by_value (exact indicator lookup, the new match=exact search), '
                             'audit_logs_by_created (date-range search) and audit_logs_by_severity_created (severity in a '
                             'time window: equality column first, then the range).'),
               ('Required code change: ', 'the Sprint I date filter substr(created_at,1,10)>=? cannot use any index; it '
                                          'was rewritten as the equivalent range created_at>=? AND created_at<date(?, '
                                          '\'+1 day\'), keeping date_to inclusive.'),
               ('Rejected: ', 'single-column indexes on severity, source and related_service. With only 4-5 distinct '
                              'values, a paginated query fills its page almost immediately by scanning in id order, so '
                              f'the index gave {rejected_range()} while adding write cost and space.')])
    r.heading('Demonstration', 2)
    r.shot('ix-01-benchmark', 'Services 4 and 5', 'Enhancement 3 Database indexing', 'query plans and timings',
           'For every candidate: rows returned, plan and median time without and with the index, speed-up and decision. '
           'Adopted indexes turn SCAN into SEARCH USING INDEX; the rejected ones do not pay off.')
    r.shot('ix-02-query-plan-tests', 'Services 4 and 5', 'Enhancement 3 Database indexing', 'automated query-plan tests',
           'Tests assert that the services\' queries use the adopted indexes, that the Sprint I substr() predicate '
           'could not, and that the rejected indexes are absent.')
    r.para('Limitations: indexes cost space and slow inserts slightly (audit ingestion writes three more index '
           'entries); ANALYZE is deliberately not run at start-up so statistics from an empty table cannot mislead the '
           'planner later.', italic=True)
    r.heading('Other students\' Enhancement 3', 2)
    teammate_enhancement(r, 3)


def closing(r):
    r.heading('12. Limitations and Lessons Learned', 1)
    r.heading(f'Services 4-6 ({ME})', 2)
    r.bullets([
        'Measure before claiming: two plausible ideas (write-ahead logging, four single-column indexes) were measured '
        'and rejected; the real gains came from bounding result sets and moving aggregation to the data.',
        'Profilers see one thread: FastAPI runs synchronous endpoints in a worker thread, so naive cProfile output only '
        'showed a lock; the harness had to run the service inline.',
        'Error handler precedence: create_app registered a handler for FastAPI\'s HTTPException subclass, which beat a '
        'handler for Starlette\'s base class - found by the new tests, fixed by registering both.',
        'SQLite is shared by all services through one volume; it is simple and consistent but limits write concurrency. '
        'A server database (PostgreSQL) per service would be the next step for real horizontal scaling.',
        'Breaker and rate-limit state is per process; Redis would be needed for a shared budget across replicas.',
        'The PyBuilder build stages modules from the shared app package; splitting the package per service would remove '
        'the staging step but duplicate the shared runtime.',
    ])
    r.teammate_placeholder('Limitations and lessons learned')
    r.heading('13. References', 1)
    r.bullets(['FastAPI documentation, https://fastapi.tiangolo.com/ (exception handlers, dependencies, testing)',
               'Starlette documentation, https://www.starlette.io/ (middleware, exceptions, TestClient)',
               'PyBuilder documentation, https://pybuilder.io/ (plugins, lifecycle, @init and @after)',
               'GNU Make manual, https://www.gnu.org/software/make/manual/',
               'pytest and pytest-cov documentation, https://docs.pytest.org/, https://pytest-cov.readthedocs.io/',
               'coverage.py, https://coverage.readthedocs.io/',
               'Python cProfile and pstats, https://docs.python.org/3/library/profile.html',
               'line_profiler, https://github.com/pyutils/line_profiler; memory_profiler, https://pypi.org/project/memory-profiler/',
               'Docker and Docker Compose documentation, https://docs.docker.com/',
               'SQLite query planner and EXPLAIN QUERY PLAN, https://www.sqlite.org/queryplanner.html, https://www.sqlite.org/eqp.html',
               'SQLite write-ahead logging, https://www.sqlite.org/wal.html',
               'HTTPX MockTransport and ASGITransport, https://www.python-httpx.org/advanced/transports/',
               'Postman collections and Newman, https://learning.postman.com/docs/collections/using-newman-cli/',
               'M. Nygard, Release It!, 2nd ed. (circuit breaker pattern); M. Fowler, "CircuitBreaker", martinfowler.com',
               'RFC 9110 HTTP Semantics (status codes, Retry-After); RFC 6585 (429 Too Many Requests)',
               'Sprint I project repository and report (tag sprint1-final), ' + REPO_URL])
    r.heading('Additional references - Services 1-3 (Hasan Nasrallah)', 2)
    with authored_by('Hasan Nasrallah', TEAMMATE_SHOTS['Hasan Nasrallah'], drop_first_heading=True):
        hasan().references(r)
    r.heading(f'Additional references - Services 7-9 ({JOSEPH})', 2)
    from scripts.sprint2 import build_joseph_report as j

    j.references(r)


def git_history(r):
    r.heading('Appendix - Git history (Sprint I baseline and Sprint II work)', 1)
    r.para('As requested, the Sprint I submission is tagged sprint1-final; Sprint II work starts from that tag on branch '
           'sprint2 (Mohamad Nasrallah\'s work on mohammad/sprint-2-services-4-6), with one commit per engineering change.')
    r.shot('git-01-tag-and-branches', 'Services 4-6', 'Git history', 'sprint1-final tag and Sprint II branches',
           'The annotated tag marks the final Sprint I commit; the sprint2 branches start from it.')
    r.shot('git-02-sprint2-history', 'Services 4-6', 'Git history', 'Sprint II commits',
           'Each Sprint II change is a separate, described commit on top of sprint1-final.')
    r.shot('git-03-sprint2-diffstat', 'Services 4-6', 'Git history', 'files changed since Sprint I',
           'Files added or modified by Sprint II relative to the Sprint I tag.')
    github = {'github-sprint1-history': ('GitHub history of Sprint I (tag sprint1-final)',
                                         'github.com/j123awaida/435L/commits/sprint1-final: the Sprint I commits ending '
                                         'with the final team merge b9b4e83, which the sprint1-final tag points to.'),
              'github-sprint2-history': ('GitHub history of Sprint II (branch sprint2)',
                                         'github.com/j123awaida/435L/commits/sprint2: the Sprint II commits pushed on '
                                         'top of sprint1-final, newest first. Browser tabs and toolbars were cropped out.')}
    for name, (operation, explanation) in github.items():
        if (SHOTS / f'{name}.png').exists():
            r.shot(name, 'Services 4-6', 'Git history', operation, explanation)
        else:
            r.para(f'[{name}.png: GitHub history screenshot, added after the Sprint II branch is pushed.]', italic=True)
    r.heading('Git history - Services 1-3 (Hasan Nasrallah)', 2)
    with authored_by('Hasan Nasrallah', TEAMMATE_SHOTS['Hasan Nasrallah'], drop_first_heading=True):
        hasan().appendix(r)
    r.heading(f'Git history - Services 7-9 ({JOSEPH})', 2)
    r.para('Five commits on joseph/sprint-2-evidence cover the engineering baseline, profiling and '
           'optimization, Docker and Newman demonstrations, report evidence, and the teammate handoff. '
           'The branch is based on Sprint II commit e4f4857. Review and commit history: '
           + REPO_URL + '/pull/1.')


def main():
    r = Report()
    title_page(r)
    overview(r)
    build_section(r)
    testing_section(r)
    docker_section(r)
    profiling_section(r)
    http_section(r)
    enhancements(r)
    closing(r)
    git_history(r)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    r.doc.save(OUTPUT)
    print(f'Saved {OUTPUT} with {r.figure} figures.')
    if MISSING:
        print('Missing screenshots: ' + ', '.join(MISSING))


if __name__ == '__main__':
    main()
