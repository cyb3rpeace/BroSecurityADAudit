import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from concurrent.futures import ThreadPoolExecutor

from app.modules import hunting_pipeline as pipeline
from app.modules import hunting_pipeline_worker as worker


class WorkerClaimTests(unittest.TestCase):
    def test_two_workers_claim_one_job(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            job = pipeline.create_job(base, 1, None, None, 'result')
            pipeline.queue_job(base, 1, job['id'])
            # Replace analysis so the test exercises only the atomic claim.
            original = worker.run_analysis
            worker.run_analysis = lambda *args: args[3]
            try:
                with ThreadPoolExecutor(max_workers=2) as pool:
                    outcomes = list(pool.map(lambda name: worker.run_pending_once(base, base, worker_id=name), ('w1', 'w2')))
            finally:
                worker.run_analysis = original
            self.assertEqual(sum(value is not None for value in outcomes), 1)
            self.assertEqual(pipeline.get_job(base, 1, job['id'])['status'], 'running')


if __name__ == '__main__':
    unittest.main()
