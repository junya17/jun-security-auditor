# Reviewed Bandit exceptions (v0.1 pilot)

Recorded 2026-12-31 JST. Scope: exactly four line-specific Bandit rule suppressions
on existing, deliberately non-production examples and a negative test.
No production script, directory, global severity threshold or scanner is excluded.
These exceptions are not claims that the flagged constructs are safe to execute.

| File / scope | Rule | Reason and constraint |
|---|---|---|
| examples/sast-demo/python_review.py / sql_candidate | B608 | Deliberately unsafe offline SQL construction fixture; never run or import. Independent SAST must detect it. |
| examples/sast-demo/python_review.py / shell_candidate | B602 | Deliberately unsafe offline shell invocation fixture; never run or import. Independent SAST must detect it. |
| examples/sast-demo/python_review.py / evaluation_candidate | B307 | Deliberately unsafe offline dynamic evaluation fixture; never run or import. Independent SAST must detect it. |
| tests/test_auditor.py / test_deny_private parameterization | B104 | Non-public address is a test input to a mocked resolver; not a server bind. Test asserts rejection. |

These exceptions are proposed in PR #7 for human review before merge. Re-evaluate
on any change to the affected lines, test semantics, scanner rules or packaging;
review no later than 2027-03-31. Remove the exception if the fixture is removed
or changes its role. Never expand the scope to a production module.

The separate SAST workflow still scans examples. The regression test
`test_repository_demo_remains_visible_to_sast` asserts the actual fixture
has all four expected SAST candidates (including the unchanged JS candidate)
without executing any fixture code. The test that denies non-public
addresses is unchanged apart from formatting and the targeted annotation.
