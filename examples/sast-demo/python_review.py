"""Static-analysis fixture only. Do not call these functions or use in an app."""
# Narrow Bandit exceptions for intentionally unsafe, never-executed SAST examples.
# See docs/quality-exceptions.md. The independent scanner must still detect these.
import subprocess


def sql_candidate(cursor, name):
    cursor.execute(f"SELECT name FROM demo WHERE name = '{name}'")  # nosec B608


def shell_candidate(command):
    subprocess.run(command, shell=True)  # nosec B602


def evaluation_candidate(expression):
    return eval(expression)  # nosec B307


def parameterized_example(cursor, name):
    cursor.execute("SELECT name FROM demo WHERE name = ?", (name,))
