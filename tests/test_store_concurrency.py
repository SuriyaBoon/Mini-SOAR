from __future__ import annotations

import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path

from mini_soar.store import WorkflowStore

class StoreConcurrencyTests(unittest.TestCase):
    def test_concurrent_appends_keep_audit_chain_valid(self) -> None:
        workers = 8
        per_worker = 25

        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = str(Path(temp_dir) / "concurrency.db")
            stores = [WorkflowStore(db_path) for _ in range(workers)]
            errors: list[BaseException] = []
            barrier = threading.Barrier(workers)

            def append_events(worker: int, store: WorkflowStore) -> None:
                try:
                    barrier.wait(timeout=10)
                    for index in range(per_worker):
                        store.append_audit(
                            "concurrency_probe",
                            f"actor-{worker:02d}",
                            "system",
                            None,
                            {"worker": worker, "index": index},
                        )
                except BaseException as exc:  # noqa: BLE001 - surfaced by the assertion below
                    errors.append(exc)

            threads = [
                threading.Thread(target=append_events, args=(worker, stores[worker]))
                for worker in range(workers)
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=60)

            self.assertEqual([t.name for t in threads if t.is_alive()], [])
            self.assertEqual(errors, [])

            store = WorkflowStore(db_path)
            valid, message = store.verify_audit()
            self.assertTrue(valid, message)
            self.assertIn(f"({workers * per_worker} events)", message)

            with closing(store.connect()) as db:
                rows = db.execute(
                    "SELECT sequence, event_id FROM audit_events ORDER BY sequence"
                ).fetchall()

            sequences = [row["sequence"] for row in rows]
            event_ids = [row["event_id"] for row in rows]
            self.assertEqual(len(rows), workers * per_worker)
            self.assertEqual(sequences, list(range(1, workers * per_worker + 1)))
            self.assertEqual(len(set(event_ids)), workers * per_worker)


if __name__ == "__main__":
    unittest.main()
