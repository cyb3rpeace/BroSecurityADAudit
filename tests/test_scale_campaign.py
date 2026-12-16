"""Small deterministic scale checks for campaign coordination."""
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from app.modules.hunting_campaigns import create_campaign, list_tasks, claim_task


class CampaignScaleTests(unittest.TestCase):
    def test_500_host_campaign_creation_and_claims(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            hosts = [f'WS-{index:04d}' for index in range(500)]
            campaign = create_campaign(base, 99, 'profile', hosts, 'scale-500-hosts')
            self.assertEqual(campaign['total_hosts'], 500)
            self.assertEqual(len(list_tasks(base, 99, campaign['id'], limit=500)['items']), 500)
            claimed = [claim_task(base, 99, f'worker-{index}') for index in range(500)]
            self.assertEqual(len({task['id'] for task in claimed}), 500)
            self.assertIsNone(claim_task(base, 99, 'worker-extra'))

    def test_duplicate_hostname_is_rejected_before_writes(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            with self.assertRaises(ValueError):
                create_campaign(base, 99, 'profile', ['WS-01', 'ws-01.'], 'scale-duplicate')
            self.assertFalse((base / 'campaigns.sqlite').exists())


if __name__ == '__main__':
    unittest.main()
