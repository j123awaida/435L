"""Hold an exclusive write lock on the shared SQLite database for a while (Sprint II, 503 demo).

Simulates a maintenance job or a stuck writer. While the lock is held, any write to Services 4
or 5 waits DATABASE_BUSY_TIMEOUT seconds and then receives 503 Service Unavailable with
Retry-After, instead of hanging or crashing. Run it inside a container, so it uses the same
database file:

    docker compose exec -T threat-intelligence python - 25 < scripts/sprint2/hold_database_lock.py
"""
import os
import sqlite3
import sys
import time

seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 25
connection = sqlite3.connect(os.environ['DATABASE_PATH'], isolation_level=None)
connection.execute('BEGIN EXCLUSIVE')
print(f'Exclusive lock acquired on {os.environ["DATABASE_PATH"]}; holding it for {seconds:g} s', flush=True)
time.sleep(seconds)
connection.execute('ROLLBACK')
print('Lock released; writes succeed again.', flush=True)
