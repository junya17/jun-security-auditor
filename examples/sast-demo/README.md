# Offline SAST fixture

These are intentionally unsafe snippets for **static review only**. No function
is invoked. Do not execute, import, serve, or copy them into a real application.
Register this directory as an authorized source and use the SAST button.

Expected: four review candidates (SQL construction, shell invocation, dynamic
evaluation, DOM HTML write). The parameterized SQL and textContent examples
should not trigger these rules. The scanner does not prove exploitability.
