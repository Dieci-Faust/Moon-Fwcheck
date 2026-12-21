"""Check the mutation runner's verdicts without compiling a project."""

import unittest

from check_mutations import classify


PASS = "Total tests: 2, passed: 2, failed: 0.\n"
FAIL = "Total tests: 2, passed: 1, failed: 1.\n"
WITNESS = '[module] test parser_test.mbt:5 ("case") failed: assertion\n'


class MutationVerdictTest(unittest.TestCase):
    def test_clean_run(self):
        self.assertEqual(classify(0, PASS, None), ("pass", 2, ""))

    def test_failure_with_witness(self):
        self.assertEqual(classify(1, WITNESS + FAIL, 2), ("killed", 2, WITNESS.strip()))

    def test_rejects_unreliable_verdicts(self):
        for code, output in [
            (2, "compile error"), (0, WITNESS + FAIL), (1, PASS), (1, FAIL),
            (-9, WITNESS + FAIL), (1, WITNESS + FAIL + PASS),
            (1, WITNESS + "Total tests: 1, passed: 0, failed: 1.\n"),
            (1, WITNESS + "Total tests: 2, passed: 2, failed: 1.\n"),
            (0, "Total tests: 0, passed: 0, failed: 0.\n"),
        ]:
            with self.subTest(code=code, output=output):
                self.assertEqual(classify(code, output, 2)[0], "error")


if __name__ == "__main__":
    unittest.main()
