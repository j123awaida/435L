"""Run selected requests of the Sprint II Postman collection with Newman (Mohamad Nasrallah).

    python -m scripts.sprint2.run_postman "1 Service 4 status codes" "400 Malformed JSON body"
    python -m scripts.sprint2.run_postman "1 Service 4 status codes" "201 Create threat indicator" "409 Duplicate indicator"
    python -m scripts.sprint2.run_postman "5 Circuit breaker"                     (whole folder)
    python -m scripts.sprint2.run_postman --lock-database 20 "7 Database unavailable"

The "0 Authentication" folder runs first, so every run logs in for real; tokens are carried to the
selected requests in collection variables and never printed. With --lock-database N, an exclusive
lock is taken on the shared database inside the --lock-container container after login and
before the selected requests (scripts/sprint2/hold_database_lock.py), so the failure being
demonstrated cannot break the login itself.

Newman prints each request (method, URL, body), the HTTP status and the response body through the
collection's console logging. Passwords come from the git-ignored private environment in data/.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

COLLECTION = Path('postman/Mohammad-Sprint2-Services-4-5-6.postman_collection.json')
ENVIRONMENT = Path('data/sprint2-newman-private.environment.json')
NEWMAN = ['npx', '--no-install', 'newman', 'run']
OPTIONS = ['--reporters', 'cli', '--reporter-cli-no-summary', '--reporter-cli-no-banner', '--color', 'on',
           '--disable-unicode']


HIDE_LOGINS = False


def newman(collection_path, *extra, environment):
    if HIDE_LOGINS:
        return newman_without_logins(collection_path, *extra, environment=environment)
    return subprocess.call(NEWMAN + [str(collection_path), '-e', str(environment)] + OPTIONS + list(extra),
                           shell=sys.platform == 'win32')


def newman_without_logins(collection_path, *extra, environment):
    """Same run, but login/setup blocks are summarized by name and status. A failing block is printed in full."""
    # Newman counts color codes as text when it wraps and can cut one in half, so colors are added afterwards.
    options = ['off' if option == 'on' else option for option in OPTIONS]
    process = subprocess.Popen(NEWMAN + [str(collection_path), '-e', str(environment)] + options + list(extra),
                               shell=sys.platform == 'win32', stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, encoding='utf-8', errors='replace',
                               env=os.environ | {'NODE_NO_WARNINGS': '1', 'NODE_OPTIONS': '--require ./scripts/sprint2/wide_console.js'})
    plain = lambda text: re.sub(r'\x1b\[[0-9;]*m', '', text)
    block, passed = [], []

    def summary():
        if passed:
            print(textwrap.fill('  ok  ' + ', '.join(passed), 150, subsequent_indent='      '))
        passed.clear()

    def flush():
        text = plain(''.join(block))
        if text.lstrip().startswith('Sub-folder Login') and not re.search(r'^\s*\d+\.|Error', text, re.M):
            status = re.search(r'\[(\d+ [^,]+),', text)
            passed.append(f'{plain(block[0]).replace("Sub-folder ", "").strip()} [{status.group(1) if status else "?"}]')
        else:
            if block:
                summary()
            print(''.join(block).replace('  Pass  ', '  [32mPass[39m  '), end='')
        block.clear()

    for line in process.stdout:
        if plain(line).lstrip().startswith(('Sub-folder', 'Folder')):
            flush()
        block.append(line)
    flush()
    summary()
    return process.wait()


def main():
    global HIDE_LOGINS
    parser = argparse.ArgumentParser()
    parser.add_argument('--lock-database', type=float, metavar='SECONDS',
                        help='hold an exclusive database lock (inside Docker) after login for SECONDS')
    parser.add_argument('--collection', default=str(COLLECTION), help='collection file (default: the Services 4-6 collection)')
    parser.add_argument('--environment', default=str(ENVIRONMENT), help='private environment file with passwords')
    parser.add_argument('--lock-container', default='threat-intelligence', help='Compose service that takes the lock')
    parser.add_argument('--hide-logins', action='store_true', help='summarize login and setup requests in one line each')
    parser.add_argument('folder')
    parser.add_argument('requests', nargs='*')
    args = parser.parse_args()
    HIDE_LOGINS = args.hide_logins
    sys.stdout.reconfigure(encoding='utf-8')
    os.system('')  # turns on ANSI colors in the Windows console

    environment = Path(args.environment)
    collection = json.loads(Path(args.collection).read_text(encoding='utf-8'))
    folders = {f['name']: f for f in collection['item']}
    selected = folders[args.folder]
    if args.requests:
        items = {i['name']: i for i in selected['item']}
        missing = [n for n in args.requests if n not in items]
        if missing:
            raise SystemExit(f'Unknown request(s) in {args.folder!r}: {missing}')
        selected = dict(selected, item=[items[n] for n in args.requests])

    with tempfile.TemporaryDirectory() as directory:
        directory = Path(directory)
        if not args.lock_database:
            collection['item'] = [folders['0 Authentication'], selected]
            path = directory / 'selection.json'
            path.write_text(json.dumps(collection), encoding='utf-8')
            return newman(path, environment=environment)
        # Log in first and export the environment (the tokens live there), then take the lock.
        collection['item'] = [folders['0 Authentication']]
        login = directory / 'login.json'
        login.write_text(json.dumps(collection), encoding='utf-8')
        exported = directory / 'authenticated.environment.json'
        if newman(login, '--export-environment', str(exported), environment=environment):
            return 1
        command = ['docker', 'compose', 'exec', '-T', args.lock_container, 'python', '-', f'{args.lock_database:g}']
        print('> ' + ' '.join(command) + ' < scripts/sprint2/hold_database_lock.py', flush=True)
        with open('scripts/sprint2/hold_database_lock.py', 'rb') as script:
            locker = subprocess.Popen(command, stdin=script)
        time.sleep(4)  # let the lock be acquired before the requests are sent
        collection['item'] = [selected]
        path = directory / 'selection.json'
        path.write_text(json.dumps(collection), encoding='utf-8')
        status = newman(path, environment=exported)
        locker.wait()
        return status


if __name__ == '__main__':
    sys.exit(main())
