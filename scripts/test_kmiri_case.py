"""Targeted checks for the single-case original-libc trace audit."""
import runpy
import unittest
from pathlib import Path

audit = runpy.run_path(str(Path(__file__).with_name("kmiri-case.py")))["audit"]
WRITE = b"""[relibc] unistd::write
[relibc] redox::write
[kmiri user] flow 0: syscall 553648132(0x1, 0x1700, 0xd, 0x0, 0x0, 0x0)
Hello World!
[kmiri user] flow 0: 553648132 returned 13
Redox user syscalls OK
Redox frames after exit: 277
"""


class Audit(unittest.TestCase):
    def passed(self, data):
        return audit("relibc/unistd/write", data, b"Hello World!\n")[1]

    def test_two_rounds(self):
        self.assertTrue(self.passed(WRITE * 2))
        self.assertFalse(self.passed(WRITE))

    def test_each_round_requires_both_entries(self):
        for entry in (b"unistd::write", b"redox::write"):
            self.assertFalse(self.passed(WRITE + WRITE.replace(entry, b"")))

    def test_wrong_output(self):
        self.assertFalse(self.passed(WRITE.replace(b"World", b"world") + WRITE))

    def test_bootstrap_call_does_not_count(self):
        bootstrap = b"[kmiri user] flow 0: syscall 553648132(0x1)\n"
        self.assertFalse(self.passed(bootstrap + WRITE.replace(b"syscall 553648132", b"syscall 1") + WRITE))


if __name__ == "__main__":
    unittest.main()
