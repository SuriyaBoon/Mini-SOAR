from __future__ import annotations

import importlib
import importlib.resources
import json
import os
import tempfile
import unittest

import mini_soar.playbooks


class PackagingTests(unittest.TestCase):
    def test_playbook_config_is_packaged(self) -> None:
        resource = importlib.resources.files("mini_soar").joinpath("data").joinpath(
            "response-playbooks.json"
        )
        self.assertTrue(resource.is_file())

        payload = json.loads(resource.read_text(encoding="utf-8"))
        playbook_ids = {playbook["playbook_id"] for playbook in payload["playbooks"]}

        self.assertEqual(playbook_ids, {"PB-BF-001", "PB-ML-001", "PB-PE-001"})
        self.assertEqual(len(mini_soar.playbooks.PLAYBOOKS), 3)

    def test_playbook_config_is_not_loaded_from_repo_root(self) -> None:
        original_cwd = os.getcwd()
        try:
            with tempfile.TemporaryDirectory() as temp_dir:
                try:
                    os.chdir(temp_dir)
                    reloaded = importlib.reload(mini_soar.playbooks)
                    self.assertEqual(len(reloaded.PLAYBOOKS), 3)
                    self.assertEqual(
                        sorted(
                            playbook["playbook_id"]
                            for playbook in reloaded.PLAYBOOKS.values()
                        ),
                        ["PB-BF-001", "PB-ML-001", "PB-PE-001"],
                    )
                finally:
                    os.chdir(original_cwd)
        finally:
            importlib.reload(mini_soar.playbooks)


if __name__ == "__main__":
    unittest.main()
