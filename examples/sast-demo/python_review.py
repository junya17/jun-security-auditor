"""Static-analysis fixture only. Do not call these functions or use in an app."""
import subprocess


def sql_candidate(cursor, name):
    cursor.execute(f"SELECT name FROM demo WHERE name = '{name}'")


def shell_candidate(command):
    subprocess.run(command, shell=True)


def evaluation_candidate(expression):
    return eval(expression)


def parameterized_example(cursor, name):
    cursor.execute("SELECT name FROM demo WHERE name = ?", (name,))
