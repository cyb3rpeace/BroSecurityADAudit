"""Offline orchestration regression tests; run with stdlib unittest."""
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from app.modules import hunting_campaigns as campaigns
from app.modules import hunting_pipeline as pipeline


class CampaignLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.base = Path(self.directory.name)
        self.campaign = campaigns.create_campaign(
            self.base, 7, 'profile', ['DC01'], 'regression-key', 1)
        self.task = campaigns.claim_task(self.base, 7, 'worker-1')

    def bind(self):
        return campaigns.bind_result(self.base, 7, self.task['id'],
                                     self.campaign['id'], ['dc01'], 'result-1', 4)

    def current(self):
        return campaigns.get_campaign(self.base, 7, self.campaign['id'])

    def test_acceptance_is_not_analysis_completion(self):
        self.bind()
        pending = self.current()
        self.assertEqual(pending['status'], 'running')
        self.assertEqual(pending['analysis_pending'], 1)
        self.assertEqual(pending['progress_percent'], 0)
        campaigns.mark_result_analyzed(self.base, 7, 'result-1')
        done = self.current()
        self.assertEqual(done['status'], 'completed')
        self.assertIsNotNone(done['finished_at'])
        self.assertEqual(done['analysis_completed'], 1)
        self.assertEqual(done['progress_percent'], 100)

    def test_analysis_failure_finalizes_partial(self):
        self.bind()
        campaigns.mark_result_analyzed(self.base, 7, 'result-1', False)
        self.assertEqual(self.current()['status'], 'partial')

    def test_duplicate_binding_does_not_reset_analysis(self):
        self.bind()
        campaigns.mark_result_analyzed(self.base, 7, 'result-1')
        self.assertEqual(self.bind()['status'], 'analyzed')

    def test_cancel_preserves_analyzed_evidence(self):
        other = campaigns.create_campaign(self.base, 7, 'profile',
                                          ['WS01', 'WS02'], 'other-campaign')
        tasks = campaigns.list_tasks(self.base, 7, other['id'])['items']
        campaigns.bind_result(self.base, 7, tasks[0]['id'], other['id'],
                              ['WS01'], 'other-result', 3)
        campaigns.mark_result_analyzed(self.base, 7, 'other-result')
        campaigns.change_campaign(self.base, 7, other['id'], 'cancel')
        after = campaigns.list_tasks(self.base, 7, other['id'])['items']
        self.assertEqual(after[0]['status'], 'analyzed')
        self.assertEqual(after[1]['status'], 'cancelled')

    def test_tenant_cannot_finish_another_result(self):
        self.bind()
        self.assertIsNone(campaigns.mark_result_analyzed(self.base, 8, 'result-1'))
        self.assertEqual(self.current()['analysis_pending'], 1)

    def test_heartbeat_renews_lease_without_changing_progress(self):
        updated = campaigns.heartbeat_task(self.base, 7, self.task['id'], 'worker-1', 600)
        self.assertEqual(updated['status'], 'leased')
        self.assertEqual(updated['progress_percent'], 0)
        self.assertGreater(updated['lease_expires_at'], self.task['lease_expires_at'])

    def test_wrong_worker_cannot_heartbeat(self):
        with self.assertRaises(PermissionError):
            campaigns.heartbeat_task(self.base, 7, self.task['id'], 'other-worker')

    def test_worker_cannot_set_analysis_or_bind_result(self):
        for status in ('analyzed', 'succeeded', 'validating', 'analyzing', 'pending'):
            with self.subTest(status=status), self.assertRaises(ValueError):
                campaigns.update_task(self.base, 7, self.task['id'], 'worker-1', status)
        with self.assertRaises(ValueError):
            campaigns.update_task(self.base, 7, self.task['id'], 'worker-1',
                                  'running', result_id='unverified')

    def test_expired_lease_cannot_update(self):
        with campaigns.connection(self.base) as db:
            db.execute("UPDATE tasks SET lease_expires_at='2000-01-01T00:00:00+00:00' WHERE id=?", (self.task['id'],))
        with self.assertRaises(PermissionError):
            campaigns.update_task(self.base, 7, self.task['id'], 'worker-1', 'running')

    def test_cancelled_task_cannot_be_resurrected(self):
        campaigns.change_campaign(self.base, 7, self.campaign['id'], 'cancel')
        with self.assertRaises(ValueError):
            campaigns.update_task(self.base, 7, self.task['id'], 'worker-1', 'running')

    def test_progress_monotonic_and_lease_renewed(self):
        first = campaigns.update_task(self.base, 7, self.task['id'], 'worker-1', 'uploading', 70)
        second = campaigns.update_task(self.base, 7, self.task['id'], 'worker-1', 'uploading', 20)
        self.assertEqual(second['progress_percent'], 70)
        self.assertGreaterEqual(second['lease_expires_at'], first['lease_expires_at'])
        with self.assertRaises(ValueError):
            campaigns.update_task(self.base, 7, self.task['id'], 'worker-1', 'running')

    def test_attempt_limit_prevents_reclaim(self):
        with campaigns.connection(self.base) as db:
            db.execute("UPDATE tasks SET attempt=max_attempts, lease_expires_at='2000-01-01T00:00:00+00:00' WHERE id=?", (self.task['id'],))
        self.assertIsNone(campaigns.claim_task(self.base, 7, 'worker-2'))
        task = campaigns.list_tasks(self.base, 7, self.campaign['id'])['items'][0]
        self.assertEqual(task['status'], 'expired')
        self.assertEqual(task['last_error_code'], 'attempts_exhausted')
        self.assertEqual(self.current()['status'], 'partial')

    def test_live_final_attempt_not_expired(self):
        with campaigns.connection(self.base) as db:
            db.execute('UPDATE tasks SET attempt=max_attempts WHERE id=?', (self.task['id'],))
        self.assertIsNone(campaigns.claim_task(self.base, 7, 'worker-2'))
        self.assertEqual(self.current()['counts']['leased'], 1)

    def test_analysis_failure_cannot_trigger_recollection(self):
        self.bind()
        campaigns.mark_result_analyzed(self.base, 7, 'result-1', False)
        with self.assertRaises(ValueError):
            campaigns.retry_task(self.base, 7, self.task['id'])
        self.assertIsNone(campaigns.claim_task(self.base, 7, 'worker-2'))

    def test_retry_clears_previous_collection_progress(self):
        campaigns.update_task(self.base, 7, self.task['id'], 'worker-1', 'failed', 80, 900, 4)
        task = campaigns.retry_task(self.base, 7, self.task['id'])
        self.assertEqual(task['attempt'], 1)
        self.assertEqual(task['progress_percent'], 0)
        self.assertEqual(task['bytes_received'], 0)
        self.assertIsNone(task['lease_owner'])
        next_task = campaigns.claim_task(self.base, 7, 'worker-2')
        self.assertEqual(next_task['attempt'], 2)

    def test_cancelled_campaign_cannot_retry_failed_task(self):
        campaigns.update_task(self.base, 7, self.task['id'], 'worker-1', 'failed')
        campaigns.change_campaign(self.base, 7, self.campaign['id'], 'cancel')
        with self.assertRaises(ValueError):
            campaigns.retry_task(self.base, 7, self.task['id'])
        self.assertEqual(self.current()['status'], 'cancelled')

    def test_parallel_claims_are_unique(self):
        from concurrent.futures import ThreadPoolExecutor
        campaigns.create_campaign(self.base, 9, 'profile',
                                  [f'WS-{n}' for n in range(32)], 'parallel-campaign')
        with ThreadPoolExecutor(max_workers=8) as executor:
            tasks = list(executor.map(lambda n: campaigns.claim_task(self.base, 9, f'w-{n}'), range(32)))
        self.assertEqual(len({task['id'] for task in tasks}), 32)
        self.assertIsNone(campaigns.claim_task(self.base, 9, 'extra'))

    def test_retry_analysis_preserves_evidence_and_collection_attempts(self):
        self.bind()
        campaigns.mark_result_analyzed(self.base, 7, 'result-1', False)
        task = campaigns.prepare_analysis_retry(self.base, 7, self.task['id'], 'result-1')
        self.assertEqual(task['status'], 'analyzing')
        self.assertEqual(task['result_id'], 'result-1')
        self.assertEqual(task['attempt'], 1)
        self.assertEqual(self.current()['status'], 'running')
        campaigns.mark_result_analyzed(self.base, 7, 'result-1')
        self.assertEqual(self.current()['status'], 'completed')

    def test_pipeline_retry_is_exclusive_and_preserves_error_history(self):
        from concurrent.futures import ThreadPoolExecutor
        job = pipeline.create_job(self.base, 7, None, None, 'result-1')
        pipeline.fail(self.base, 7, job['id'], 'analysis_failed', 'original failure')
        def attempt(_):
            try:
                return pipeline.retry_analysis(self.base, 7, job['id'])
            except ValueError:
                return None
        with ThreadPoolExecutor(max_workers=4) as executor:
            outcomes = list(executor.map(attempt, range(4)))
        self.assertEqual(sum(item is not None for item in outcomes), 1)
        event = pipeline.events(self.base, 7, job['id'])[-1]
        self.assertEqual(event['payload']['previous_error_message'], 'original failure')
        with self.assertRaises(KeyError):
            pipeline.retry_analysis(self.base, 8, job['id'])

    def test_pipeline_stats_are_tenant_scoped(self):
        first = pipeline.create_job(self.base, 7, None, None, 'tenant-7')
        pipeline.create_job(self.base, 8, None, None, 'tenant-8')
        pipeline.queue_job(self.base, 7, first['id'])
        stats = pipeline.operational_stats(self.base, 7)
        self.assertEqual(stats['by_status'], {'queued': 1})
        self.assertEqual(pipeline.operational_stats(self.base, 8)['by_status'], {'queued': 1})

    def test_queue_preserves_completed_job_state(self):
        job = pipeline.create_job(self.base, 7, None, None, 'terminal-queue')
        pipeline.advance(self.base, 7, job['id'], 'completed', 'done')
        queued = pipeline.queue_job(self.base, 7, job['id'])
        self.assertEqual(queued['status'], 'completed')

    def test_pipeline_stats_use_configured_stale_cutoff(self):
        job = pipeline.create_job(self.base, 7, None, None, 'stale-stats')
        pipeline.advance(self.base, 7, job['id'], 'triage', 'worker started')
        with pipeline.connection(self.base) as db:
            db.execute("UPDATE jobs SET updated_at=? WHERE id=?", ('2000-01-01T00:00:00+00:00', job['id']))
        self.assertEqual(pipeline.operational_stats(self.base, 7, 60)['stale_running'], 1)

    def test_stale_pipeline_job_is_recovered(self):
        job = pipeline.create_job(self.base, 7, None, None, 'stale-result')
        pipeline.advance(self.base, 7, job['id'], 'triage', 'worker started')
        with pipeline.connection(self.base) as db:
            db.execute("UPDATE jobs SET updated_at=? WHERE id=?", ('2000-01-01T00:00:00+00:00', job['id']))
        recovered = pipeline.recover_stale_jobs(self.base, timeout_seconds=60, company_id=7)
        self.assertEqual(recovered, [job['id']])
        current = pipeline.get_job(self.base, 7, job['id'])
        self.assertEqual(current['status'], 'failed')
        self.assertEqual(current['error_code'], 'worker_timeout')
        self.assertEqual(pipeline.events(self.base, 7, job['id'])[-1]['payload']['error_code'], 'worker_timeout')

    def test_external_worker_queue_is_durable(self):
        job = pipeline.create_job(self.base, 7, None, None, 'queued-result')
        queued = pipeline.queue_job(self.base, 7, job['id'])
        self.assertEqual(queued['status'], 'queued')
        self.assertEqual(queued['message'], 'Ожидает внешнего pipeline worker')

    def test_job_creation_idempotency(self):
        first = pipeline.create_job(self.base, 7, self.campaign['id'],
                                    self.task['id'], 'result-1')
        second = pipeline.create_job(self.base, 7, self.campaign['id'],
                                     self.task['id'], 'result-1')
        self.assertEqual(first['id'], second['id'])
        self.assertEqual(len(pipeline.events(self.base, 7, first['id'])), 1)
        self.assertEqual(pipeline.list_jobs(self.base, 7)['total'], 1)


if __name__ == '__main__':
    unittest.main()
