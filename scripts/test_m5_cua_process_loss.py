import runpy
import unittest
from pathlib import Path

VALIDATE = runpy.run_path(str(Path(__file__).with_name("m5-cua-process-loss.py")))["validate_retirement"]
NONCE = "123456abcdef"
INITIAL = "0" * 32
REPLACEMENT = "1" * 32


class ProcessLossProofTests(unittest.TestCase):
    def test_requires_retirement_of_the_armed_generation_before_replacement(self):
        retired = f"{NONCE} {INITIAL} signaled 143"
        replacement = f"{NONCE} {INITIAL} {REPLACEMENT} replacement"
        self.assertEqual(VALIDATE(NONCE, INITIAL, retired, replacement), REPLACEMENT)
        for old, new in (
            (retired, f"{NONCE} {INITIAL} {INITIAL} replacement"),
            (retired, f"{NONCE} {REPLACEMENT} {INITIAL} replacement"),
            (retired, f"000000000000 {INITIAL} {REPLACEMENT} replacement"),
            (f"{NONCE} {INITIAL} timed-out 124", replacement),
            (f"{NONCE} {INITIAL} signaled １２４", replacement),
        ):
            with self.subTest(retired=old, replacement=new), self.assertRaises(ValueError):
                VALIDATE(NONCE, INITIAL, old, new)


if __name__ == "__main__":
    unittest.main()
