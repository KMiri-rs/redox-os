"""Targeted checks for the single-case original-libc trace audit."""
import runpy
import unittest
from pathlib import Path

runner = runpy.run_path(str(Path(__file__).with_name("kmiri-case.py")))
audit = runner["audit"]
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


    def test_dup_requires_fresh_descriptor(self):
        case = "relibc/unistd/dup"
        nr, _ = runner["operations"][case]
        data = (b"[kmiri user] flow 1: syscall 537920476(0x4, 0x1700, 0x0, 0x5, 0x0, 0x0)\n"
                b"[kmiri user] flow 1: 537920476 returned 5\n")
        self.assertEqual(runner["operation_count"](case, data, nr), 1)
        self.assertEqual(runner["operation_count"](case, data.replace(b"0x4,", b"0x1,"), nr), 0)

    def test_pipe_requires_the_returned_child_and_parent_eof(self):
        trace = b"""[kmiri user] flow 2: syscall 65533(0x0)
[kmiri snapshot] fork 4 -> 5: 12 frames, 83 allocations
Redox fork child runnable pid=5
[kmiri user] flow 2: 65533 returned 5
[kmiri user] flow 3: 65533 returned 0
[kmiri user] flow 3: syscall 553648132(0x4, 0x1700, 0xc, 0x0, 0x0, 0x0)
[kmiri user] flow 3: 553648132 returned 12
[kmiri user] flow 2: 570425347 returned 12
[kmiri user] flow 2: 570425347 returned 0
Redox task 5 exited normally
"""
        check = runner["fork_transfer"]
        self.assertTrue(check(trace))
        self.assertFalse(check(WRITE))
        for old, new in [(b"pid=5", b"pid=0"), (b"returned 5", b"returned 6"),
                         (b"flow 3: syscall", b"flow 2: syscall"), (b"0x4,", b"0x1,"),
                         (b"returned 0", b"returned -9"), (b"task 5", b"task 4"),
                         (b"65533 returned 0", b"starts, a child"),
                         (b"553648132 returned 12", b"553648132 returned 11"),
                         (b"-> 5", b"-> 6"), (b"570425347 returned 0", b"570425347 returned -9")]:
            self.assertFalse(check(trace.replace(old, new)))
        self.assertFalse(check(trace + b"syscall 65534("))

    def test_worker_fork_requires_every_pid_and_iteration(self):
        lines = []
        for worker in range(1, 5):
            lines.extend([f"Redox worker {worker} in process 9", "[relibc] pthread::pthread_join"])
            for iteration in range(3):
                pid = worker * 10 + iteration
                lines.extend([
                    f"[kmiri snapshot] fork {worker} -> {pid}: 10 frames, 50 allocations",
                    f"[kmiri user] flow {worker}: 65533 returned {pid}",
                    f"[kmiri user] flow {pid}: 65533 returned 0",
                    f"[kmiri user] flow {pid}: syscall 65530(0x0, 0x0)",
                    f"Redox child {pid} exited status=0",
                    f"Redox waitpid reaped {pid}",
                    f"[kmiri user] flow {worker}: 65531 returned {pid}",
                    "[relibc] unistd::usleep",
                    f"[kmiri user] flow {worker}: 162 returned 0",
                ])
        trace = ("\n".join(lines) + "\n").encode()
        check = runner["worker_forks"]
        self.assertTrue(check(trace))
        for old, new in [(b"reaped 10", b"reaped 11"), (b"exit", b"fail"),
                         (b"fork 1 -> 10", b"fork 2 -> 10"), (b"status=0", b"status=1"),
                         (b"162 returned 0", b"162 returned -4"),
                         (b"flow 1: 65531", b"flow 2: 65531"),
                         (b"65531 returned 10", b"65531 returned -1")]:
            self.assertFalse(check(trace.replace(old, new, 1)))
        data = b"joining threads\n" + b"".join(
            f"thread {worker} loop {i}\n".encode() for i in range(3) for worker in range(4))
        self.assertTrue(runner["worker_output"](data))
        self.assertFalse(runner["worker_output"](data.replace(b"loop 2", b"loop 1", 1)))

    def test_mapping_requires_both_unmaps(self):
        case = "relibc/sys_mman/mmap"
        nr, _ = runner["operations"][case]
        maps = b"[kmiri user] flow 0: syscall 553649028(...)\n" * 2
        unmap = b"[kmiri user] flow 0: syscall 536871004(...)\n"
        self.assertEqual(runner["operation_count"](case, maps + unmap, nr), 0)
        self.assertEqual(runner["operation_count"](case, maps + unmap * 2, nr), 2)

    def test_raw_address_must_reach_kernel(self):
        trace = b"""[user-abi] syscall::syscall3
[kmiri user] flow 0: syscall 553648132(0x1, 0xdeadbeef, 0xfeedface, 0x0, 0x0, 0x0)
[kmiri user] flow 0: 553648132 returned -14
Redox user syscalls OK
Redox frames after exit: 277
"""
        self.assertTrue(audit("acid/efault", trace * 2, b"")[1])
        for old, new in [(b"-14", b"-9"), (b"deadbeef", b"1700"), (b"flow 0: 553", b"flow 1: 553")]:
            self.assertFalse(audit("acid/efault", trace + trace.replace(old, new), b"")[1])

    def test_fork_translation_and_raw_abi_grades(self):
        grade = runner["grade"]
        self.assertEqual(grade("relibc/unistd/pipe"), "L1")
        self.assertEqual(grade("acid/efault"), "raw-abi")
        self.assertEqual(grade("os-test/basic/time/clock_gettime"), "L1")
        self.assertEqual(grade("new-case"), "pending")

    def test_clock_requires_monotonic_time(self):
        trace = b"""[relibc] time::clock_gettime
[relibc] redox::clock_gettime
[kmiri user] flow 1: syscall 265(0x4, 0x1700, 0x0, 0x0, 0x0, 0x0)
[kmiri user] flow 1: 265 returned 0
Redox user syscalls OK
Redox frames after exit: 277
"""
        case = "os-test/basic/time/clock_gettime"
        self.assertTrue(audit(case, trace * 2, b"")[1])
        self.assertFalse(audit(case, trace + trace.replace(b"0x4,", b"0x1,"), b"")[1])


if __name__ == "__main__":
    unittest.main()
