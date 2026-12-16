import unittest
from unittest.mock import patch

from app.modules.hunting_builder import compile_config


class BuilderContractTests(unittest.TestCase):
    def profile(self, artifacts):
        return {'id': 'a' * 32, 'campaign_id': 'campaign-1', 'platform': 'windows', 'artifacts': artifacts, 'timeout_seconds': 300, 'event_days': 7}

    def test_persistence_profiles_compile_with_builtin_artifacts(self):
        certificate = '-----BEGIN CERTIFICATE-----\n' + ('A' * 600) + '\n-----END CERTIFICATE-----'
        with patch('app.modules.hunting_builder.certificate_info', return_value=(certificate, 'f' * 64)):
            encoded, manifest = compile_config(self.profile(['host', 'processes', 'network', 'services', 'tasks', 'startup']), certificate)
        self.assertIn(b'Windows.System.Services', encoded)
        self.assertIn(b'Windows.System.TaskScheduler', encoded)
        self.assertIn(b'Windows.Sys.StartupItems', encoded)
        self.assertEqual(manifest['schema'], 'brosec.collector-config.v1')

    def test_reviewed_windows_sources_are_compiled(self):
        certificate = '-----BEGIN CERTIFICATE-----\n' + ('A' * 600) + '\n-----END CERTIFICATE-----'
        artifacts = ['host', 'accounts', 'security_events', 'powershell_events', 'defender_events', 'rdp_events', 'wmi_persistence', 'registry_run_keys', 'prefetch', 'amcache', 'lnk_jump_lists', 'srum']
        with patch('app.modules.hunting_builder.certificate_info', return_value=(certificate, 'f' * 64)):
            encoded, manifest = compile_config(self.profile(artifacts), certificate)
            mft_encoded, _mft_manifest = compile_config(self.profile(['host', 'mft_usn']), certificate)
            with self.assertRaises(ValueError):
                compile_config(self.profile(['host', 'security_events', 'mft_usn']), certificate)
        text = encoded.decode('utf-8')
        mft_text = mft_encoded.decode('utf-8')
        for needle in ['Windows.EventLogs.Evtx', 'Windows.Forensics.Prefetch', 'Windows.Forensics.Amcache', 'Windows.Forensics.Lnk', 'Windows.Forensics.JumpLists', 'parse_ese(', 'UploadLnk=FALSE', 'UploadTarget=FALSE', 'IncludeFilesAccessed=FALSE', "IDRegex='^4688$'", 'LIMIT 45000', 'frombase64string']:
            self.assertIn(needle, text)
        self.assertNotIn('4672|4688|4697', text)
        self.assertNotIn('Windows.NTFS.MFT', text)
        self.assertIn('Windows.NTFS.MFT', mft_text)
        self.assertIn('Windows.Forensics.Usn', mft_text)
        self.assertIn(r'\.(exe|dll|scr|ps1|bat|cmd|vbs|js|hta|msi)$', mft_text)
        self.assertNotIn('Artifact.Windows.Forensics.SRUM', text)
        self.assertIn('timestamp(string=', text)
        self.assertNotIn('PRIVATE KEY', text)
        self.assertEqual(manifest['artifacts'], artifacts)

    def test_linux_sources_use_checked_artifacts(self):
        certificate = '-----BEGIN CERTIFICATE-----\n' + ('A' * 600) + '\n-----END CERTIFICATE-----'
        profile = self.profile(['host', 'linux_services', 'linux_crontab', 'linux_suid'])
        profile['platform'] = 'linux'
        with patch('app.modules.hunting_builder.certificate_info', return_value=(certificate, 'f' * 64)):
            encoded, _manifest = compile_config(profile, certificate)
        text = encoded.decode('utf-8')
        self.assertIn('Linux.Sys.SUID', text)
        self.assertIn('/etc/cron.d/*', text)
        self.assertIn('/etc/systemd/system/*.service', text)
        self.assertNotIn('upload(', text)
        self.assertNotIn('FROM info() LIMIT 5000', text)

    def test_unknown_artifact_fails_closed(self):
        certificate = '-----BEGIN CERTIFICATE-----\n' + ('A' * 600) + '\n-----END CERTIFICATE-----'
        with patch('app.modules.hunting_builder.certificate_info', return_value=(certificate, 'f' * 64)):
            with self.assertRaises(ValueError):
                compile_config(self.profile(['host', 'processes', 'network', 'unknown']), certificate)


if __name__ == '__main__':
    unittest.main()
