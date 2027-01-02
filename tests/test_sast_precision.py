"""Offline regression cases; fixture source is only parsed, never executed."""
from collections import Counter
import unittest

from jun_security_auditor.sast import js_candidates, python_candidates


class SastPrecisionTests(unittest.TestCase):
    def test_archive_filter_must_be_explicit_data_literal(self):
        source = '''archive.extractall(path)
archive.extractall(path, filter=None)
archive.extractall(path, filter="fully_trusted")
archive.extractall(path, filter="tar")
archive.extractall(path, filter=custom_filter)
archive.extractall(path, filter="data")
archive.extractall(path, **options)
'''
        self.assertEqual(
            list(python_candidates(source)),
            [("archive-extraction", line) for line in (1, 2, 3, 4, 5, 7)],
        )

    def test_archive_expressions_are_not_assumed_safe(self):
        source = '''archive.extractall(path, filter="da" + "ta")
archive.extractall(path, filter=filters.get("data"))
'''
        self.assertEqual(
            list(python_candidates(source)),
            [("archive-extraction", 1), ("archive-extraction", 2)],
        )

    def test_fixed_html_without_semicolon_followed_by_statement(self):
        source = '''view.innerHTML = "<p>fixed</p>"
view.textContent = value
view.outerHTML = "<p>fixed</p>"
const another = value
view.innerHTML = "fixed" // comment
render()
'''
        self.assertEqual(list(js_candidates(source, Counter())), [])

    def test_dynamic_html_continuations_still_warn(self):
        cases = [
            'view.innerHTML = "fixed"\n + value',
            'view.innerHTML = "fixed"\n.replace(pattern, value)',
            'view.innerHTML = "fixed"\n[expression]',
            'view.innerHTML = "fixed"\n in object',
            'view.innerHTML = "fixed"\n instanceof Type',
            'view.innerHTML = value\nrender()',
            'view.innerHTML ||= value',
            'view.innerHTML &&= value',
            'view.innerHTML ??= value',
        ]
        for source in cases:
            with self.subTest(source=source):
                self.assertEqual(
                    list(js_candidates(source, Counter())), [("dom-html", 1)]
                )

    def test_fixed_html_with_or_without_semicolon(self):
        for source in ('view.innerHTML = "fixed";', 'view.innerHTML = "fixed"'):
            with self.subTest(source=source):
                self.assertEqual(list(js_candidates(source, Counter())), [])


if __name__ == "__main__":
    unittest.main()
