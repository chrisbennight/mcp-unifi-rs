import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


smoke = load("smoke_image")


class ImageSmokeTests(unittest.TestCase):
    def test_each_surface_uses_fake_credentials_and_no_network(self):
        for surface, prefix in (("network", "CONTROLLER"), ("protect", "PROTECT")):
            with self.subTest(surface=surface), patch.object(smoke.subprocess, "run") as run:
                run.return_value.returncode = 0
                smoke.smoke("example/image:source", surface)
                create = run.call_args_list[0]
                argv = create.args[0]
                self.assertIn("--pull=never", argv)
                self.assertEqual(argv[-1], "example/image:source")
                self.assertEqual(argv[argv.index("--network") + 1], "none")
                self.assertIn("--read-only", argv)
                self.assertEqual(create.kwargs["env"]["UNIFI_MCP_SURFACE"], surface)
                key = "UNIFI_MCP_" + prefix + "_API_KEY"
                self.assertIn(key, argv)
                self.assertTrue(create.kwargs["env"][key].startswith("smoke-"))
                self.assertFalse(any("smoke-controller-password" in arg for arg in argv))
                self.assertIn("/mcp-unifi-rs", run.call_args_list[2].args[0])
                self.assertEqual(run.call_args_list[-1].args[0][:3], ["docker", "rm", "-f"])

    def test_liveness_failure_is_reported_and_container_removed(self):
        with patch.object(smoke.subprocess, "run") as run, patch.object(smoke.time, "sleep"):
            run.return_value.returncode = 1
            with self.assertRaisesRegex(RuntimeError, "network container failed"):
                smoke.smoke("example/image:source", "network")
            probes = [call for call in run.call_args_list if call.args[0][1] == "exec"]
            self.assertEqual(len(probes), 30)
            self.assertEqual(run.call_args_list[-1].args[0][:3], ["docker", "rm", "-f"])

    def test_start_failure_still_removes_container(self):
        with patch.object(smoke.subprocess, "run") as run:
            run.side_effect = [None, subprocess.CalledProcessError(1, ["docker", "start"]), None]
            with self.assertRaises(subprocess.CalledProcessError):
                smoke.smoke("example/image:source", "protect")
            self.assertEqual(run.call_args_list[-1].args[0][:3], ["docker", "rm", "-f"])


if __name__ == "__main__":
    unittest.main()
