#!/usr/bin/env python3
"""No router access: exercise the readiness probe with deterministic replies."""
import unittest

from render_report import queue_deltas
from verify_router import (
    core_has_ebpf,
    read_queue_config,
    validate_job_dir,
    wait_core_ready,
)


class ReadinessTests(unittest.TestCase):
    """Checks configuration and remote replies without making SSH calls."""

    def test_per_queue_deltas_and_generation(self):
        before = "\n".join(f"QUEUE: {n} 45 2 0 4294967295" for n in range(10010, 10014))
        after = before.replace("2 0 4294967295", "4 1 10", 1)
        queues = queue_deltas(before, after)
        self.assertEqual(queues[10010], {"packets": 11, "dropped": 2, "user_dropped": 1})
        self.assertEqual(queues[10013]["packets"], 0)
        with self.assertRaises(ValueError):
            queue_deltas(before, "")
        with self.assertRaises(ValueError):
            queue_deltas(before, after.replace("45 ", "99 "))

    def test_job_directory_requires_exact_mktemp_name(self) -> None:
        path = "/tmp/uarf-suite.Abcd12"
        self.assertEqual(validate_job_dir(path, "uarf-suite"), path)
        for bad in [path + "/child", path + " ", path + "\n", path[:-1]]:
            with self.subTest(path=bad), self.assertRaises(ValueError):
                validate_job_dir(bad, "uarf-suite")

    def test_option_values_do_not_enable_ebpf(self) -> None:
        for option in ["--stats-file", "--stats-interval", "--preserve-mark-mask"]:
            self.assertFalse(core_has_ebpf(["uarf-core", option, "--ebpf", "x"]))

    def test_worker_count_agrees_with_luci(self) -> None:
        for count in ["0", "17", "65536"]:
            with self.subTest(count=count), self.assertRaises(AssertionError):
                read_queue_config(lambda cmd: count if ".queues " in cmd else "0")

    def test_unrelated_command_is_not_ready(self) -> None:
        replies = iter(["43", "100", "/bin/other", "10010 43"])
        with self.assertRaises(AssertionError):
            wait_core_ready(lambda _: next(replies), [], 0, 1, 10010, 1, 0)

    def test_waits_past_old_pid_absent_pid_and_partial_new_queues(self):
        pids = iter(['42', '', '43', '43', '43'])
        queues = iter(['10010 43', '10010 43\n10011 43'])
        def remote(cmd):
            if cmd.startswith('pidof'):
                return next(pids)
            if '/stat' in cmd:
                return '1234'
            if '/cmdline' in cmd:
                return '\0'.join(['/usr/bin/uarf-core', '-q', '10010', '-n', '2', '--ebpf', '/test/uarf-ebpf'])
            return next(queues)
        self.assertEqual(wait_core_ready(remote, ['42'], 1, 2, 10010, attempts=4, delay=0), '43')

    def test_unrelated_queue_numbers_do_not_satisfy_readiness(self):
        def remote(cmd):
            if cmd.startswith('pidof'):
                return '43'
            if '/stat' in cmd:
                return '1234'
            if '/cmdline' in cmd:
                return '\0'.join(['/usr/bin/uarf-core', '-q', '10010', '-n', '2'])
            return '10020 43\n10021 43'
        with self.assertRaises(AssertionError):
            wait_core_ready(remote, ['42'], 0, 2, 10010, attempts=1, delay=0)

    def test_ebpf_iface_option_is_not_the_ebpf_enable_option(self):
        def remote(cmd):
            if cmd.startswith('pidof'):
                return '43'
            if '/stat' in cmd:
                return '1234'
            if '/cmdline' in cmd:
                return '/usr/bin/uarf-core\0--ebpf-iface\0br-lan'
            return '10010 43'
        with self.assertRaises(AssertionError):
            wait_core_ready(remote, [], 1, 1, 10010, attempts=1, delay=0)
        self.assertEqual(wait_core_ready(remote, [], 0, 1, 10010, attempts=1, delay=0), '43')

    def test_custom_ua_quotes_are_not_shell_syntax(self):
        def remote(cmd):
            if cmd.startswith('pidof'):
                return '43'
            if '/stat' in cmd:
                return '1234'
            if '/cmdline' in cmd:
                return '\0'.join(['/usr/bin/uarf-core', '-f', "Agent's --ebpf", '-q', '10010'])
            return '10010 43'
        self.assertEqual(wait_core_ready(remote, [], 0, 1, 10010, attempts=1, delay=0), '43')

    def test_custom_ua_equal_to_ebpf_flag_does_not_enable_ebpf(self):
        def remote(cmd):
            if cmd.startswith('pidof'):
                return '43'
            if '/stat' in cmd:
                return '1234'
            if '/cmdline' in cmd:
                return '\0'.join(['/usr/bin/uarf-core', '-f', '--ebpf', '-q', '10010'])
            return '10010 43'
        self.assertEqual(wait_core_ready(remote, [], 0, 1, 10010, attempts=1, delay=0), '43')

    def test_mixed_old_and_new_pids_are_not_ready(self):
        pids = iter(['42 43', '43', '43'])
        def remote(cmd):
            if cmd.startswith('pidof'):
                return next(pids)
            if '/stat' in cmd:
                return '1234'
            if '/cmdline' in cmd:
                return '\0'.join(['/usr/bin/uarf-core', '-q', '10010'])
            return '10010 43'
        self.assertEqual(wait_core_ready(remote, ['42'], 0, 1, 10010, attempts=2, delay=0), '43')

    def test_exiting_process_without_cmdline_is_not_ready(self):
        def remote(cmd):
            if cmd.startswith('pidof'):
                return '43'
            if '/stat' in cmd:
                return '1234'
            if '/cmdline' in cmd:
                return ''
            return '10010 43'
        with self.assertRaises(AssertionError):
            wait_core_ready(remote, [], 0, 1, 10010, attempts=1, delay=0)

    def test_readiness_requires_a_stable_generation_and_real_ingress(self):
        def probe(links, starts, pids, first_queue=10010, attempts=1):
            def remote(cmd):
                if cmd.startswith("pidof"):
                    return next(pids)
                if "/cmdline" in cmd:
                    return "/usr/bin/uarf-core\0--ebpf\0/test/uarf-ebpf"
                if "/stat" in cmd:
                    return next(starts)
                if "ebpf_tc_attached br-lan" in cmd:
                    return next(links)
                return "\n".join(f"{first_queue + i} {4000 + i}" for i in range(4))

            return wait_core_ready(remote, [], 1, 4, 10010, attempts, 0, "br-lan")

        self.assertEqual(probe(iter(["", "attached"]), iter(["5"] * 3),
                               iter(["41"] * 3), attempts=2), "41")
        for link, start, pid, queue in [
            ("egress", "5", "41", 10010),
            ("attached", "6", "41", 10010),
            ("attached", "5", "42", 10010),
            ("attached", "5", "41", 10020),
        ]:
            with self.subTest(link=link, start=start, pid=pid, queue=queue):
                with self.assertRaises(AssertionError):
                    probe(iter([link]), iter(["5", start]), iter(["41", pid]), queue)

    def test_empty_or_invalid_queue_config_is_a_clear_validation_error(self):
        for value in ['', 'abc', '-1', '04', '99999999999']:
            with self.subTest(value=value), self.assertRaisesRegex(AssertionError, 'invalid UCI'):
                read_queue_config(lambda cmd: value)

    def test_queue_config_defaults_and_range(self):
        self.assertEqual(read_queue_config(lambda cmd: '4' if '.queues ' in cmd else '10010'), (4, 10010))
        with self.assertRaisesRegex(AssertionError, 'range'):
            read_queue_config(lambda cmd: '4' if '.queues ' in cmd else '65534')


if __name__ == '__main__':
    unittest.main()
