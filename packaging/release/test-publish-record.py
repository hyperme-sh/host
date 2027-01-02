"""Contracts for admitting a durable record from a successful signed run."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from publish_record import finalize_release
import release_record as record

REPO = 'hyperme-sh/client'
SOURCE = 'a' * 40
CONTEXT = {'run_id': '31', 'run_attempt': '2', 'sha': SOURCE, 'ref': 'refs/heads/main'}
RUN = f'https://github.com/{REPO}/actions/runs/31/attempts/2'


class SignatureTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / record.ASSET
        record.write_manifest(self.path, source_sha=SOURCE, workflow=CONTEXT)
        self.qualified = {'path': '.github/workflows/release.yml', 'head_sha': SOURCE,
                          'event': 'push', 'conclusion': 'success'}

    def verify(self, invocation=RUN):
        attestation = {'verificationResult': {'signature': {
            'certificate': {'runInvocationURI': invocation, 'sourceRepositoryDigest': SOURCE}}}}
        with (patch.object(record.subprocess, 'check_output', return_value=json.dumps([attestation])) as gh,
              patch.object(record, 'api', return_value=self.qualified) as api):
            result = record.verify_manifest(REPO, self.path, SOURCE, 'release.yml',
                                            'refs/heads/main', {'push'})
        self.assertIn(f'{REPO}/.github/workflows/release.yml', gh.call_args.args[0])
        api.assert_called_once_with(REPO, 'actions/runs/31/attempts/2')
        return result

    def test_accepts_exact_successful_run_attempt(self):
        self.assertEqual(self.verify()['source_sha'], SOURCE)

    def test_rejects_attestation_from_a_different_attempt(self):
        with self.assertRaisesRegex(ValueError, 'run attempt'):
            self.verify(RUN.removesuffix('2') + '1')

    def test_rejects_unsuccessful_run(self):
        self.qualified['conclusion'] = 'failure'
        with self.assertRaisesRegex(ValueError, 'did not succeed'):
            self.verify()

    def test_rejects_other_source_before_contacting_github(self):
        with patch.object(record.subprocess, 'check_output') as gh, self.assertRaisesRegex(ValueError, 'source'):
            record.verify_manifest(REPO, self.path, 'b' * 40, 'release.yml',
                                   'refs/heads/main', {'push'})
        gh.assert_not_called()

    def test_version_rejects_non_version_ref(self):
        self.assertEqual(record.version_tag('1.2.3'), 'v1.2.3')
        for version in ('main', 'refs/tags/v1.2.3', 'v1.02.3', 'v1.2.3-rc1'):
            with self.subTest(version=version), self.assertRaises(ValueError):
                record.version_tag(version)


class SharedRecordTests(unittest.TestCase):
    def test_attaches_host_manifest_to_existing_runtime_release(self):
        details = {'draft': False, 'prerelease': True, 'assets': [
            {'name': 'llama-runtime-image.json', 'digest': 'sha256:' + '2' * 64},
        ]}
        manifest = Path(record.ASSET)
        with (patch.object(record, 'release', return_value=details),
              patch.object(record, 'git_commit', return_value=SOURCE),
              patch.object(record, 'create_prerelease') as create,
              patch.object(record, 'publish_asset') as upload):
            record.publish_record(REPO, SOURCE, manifest)
        create.assert_not_called()
        upload.assert_called_once_with(REPO, 'test-' + SOURCE, manifest, details)


class HostPromotionTests(unittest.TestCase):
    def test_dispatch_ref_must_be_version_tag(self):
        from publish_record import admit

        with patch('publish_record.release') as release, self.assertRaisesRegex(ValueError, 'Dispatch ref'):
            admit(REPO, 'v1.2.3', 'refs/heads/main', SOURCE)
        release.assert_not_called()

    def test_refuses_missing_test_run_even_with_version_tag(self):
        from publish_record import admit

        with (patch('publish_record.git_commit', return_value=SOURCE),
              patch('publish_record.release', return_value={'draft': False, 'prerelease': True}),
              patch('publish_record.verified_record', side_effect=ValueError('missing TEST record'))):
            with self.assertRaisesRegex(ValueError, 'missing TEST'):
                admit(REPO, 'v1.2.3', 'refs/tags/v1.2.3', SOURCE)

    def test_refuses_versioned_asset_with_changed_bytes(self):
        from publish_record import admit

        manifest = {'source_sha': SOURCE, 'channel': {
            'channel': 'test', 'commit': SOURCE, 'artifacts': [{'name': 'agent', 'sha256': '4' * 64}]}}
        details = {'draft': False, 'prerelease': True, 'assets': [
            {'name': record.ASSET, 'digest': 'sha256:' + '1' * 64},
            {'name': 'tested-agent', 'digest': 'sha256:' + '3' * 64},
        ]}
        with (patch('publish_record.git_commit', return_value=SOURCE),
              patch('publish_record.release', return_value=details),
              patch('publish_record.verified_record', return_value=manifest),
              patch('publish_record.verify_ci'), patch('publish_record.download'),
              patch('publish_record.verify_host_manifest', return_value=manifest),
              patch('publish_record.sha256', return_value='1' * 64)):
            with self.assertRaisesRegex(ValueError, 'Versioned TEST asset agent'):
                admit(REPO, 'v1.2.3', 'refs/tags/v1.2.3', SOURCE)


class PromotionTests(unittest.TestCase):
    def finalize(self, previous, body):
        with tempfile.TemporaryDirectory() as temp:
            transition = Path(temp) / 'previous'
            transition.write_text(previous)
            with (patch('publish_record.release', return_value={'id': 17, 'body': body}),
                  patch('publish_record.api') as api,
                  patch.dict('os.environ', GITHUB_REPOSITORY=REPO, GITHUB_ACTOR='owner',
                             GITHUB_RUN_ID='31')):
                finalize_release(REPO, 'v1.2.3', SOURCE, transition)
            payload = api.call_args.kwargs['payload']
            api.assert_called_once_with(REPO, 'releases/17', method='PATCH', payload=payload)
            return payload

    def test_promotion_and_retry_keep_one_note_and_set_both_flags(self):
        flags = {'prerelease': False, 'make_latest': 'true'}
        first = self.finalize('1.2.2', 'Existing notes')
        body = first.pop('body')
        self.assertEqual(first, flags)
        self.assertTrue(body.startswith('Existing notes'))
        self.assertEqual(body.count('```hypermesh-promotion'), 1)
        self.assertEqual(self.finalize('1.2.2', body), flags)
        self.assertEqual(self.finalize('1.2.3', 'Existing notes'), flags)


if __name__ == '__main__':
    unittest.main()
