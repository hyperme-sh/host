"""Unit and workflow contracts for deferred Host TEST attestations."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import record_test as recorder
import release_record as signing

REPO = 'hyperme-sh/host'
REPO_ID = 17
SOURCE = 'a' * 40
NEWER = 'b' * 40
CI = dict(id=30, run_attempt=2, path='.github/workflows/ci.yml', event='push',
          head_branch='main', head_sha=SOURCE, status='completed', conclusion='success',
          repository={'id': REPO_ID}, head_repository={'id': REPO_ID})
RELEASE = dict(CI, id=40, run_attempt=1, path='.github/workflows/release.yml')
ARTIFACT = dict(id=50, name='host-test-channel-' + SOURCE, expired=False, workflow_run={
    'id': RELEASE['id'], 'head_sha': SOURCE, 'head_branch': 'main', 'repository_id': REPO_ID,
    'head_repository_id': REPO_ID,
})
PLAN = dict(source=SOURCE, artifact_id=50, publication_id=40, ci_id=30, ci_attempt=2)


def trigger(run, **overrides):
    return {'action': 'completed', 'repository': {'id': REPO_ID}, 'workflow_run': {
        key: value for key, value in dict(run, **overrides).items() if key not in {'path', 'repository'}
    }}


class CompletionTests(unittest.TestCase):
    def test_ci_finishes_before_publication(self):
        with (patch.object(recorder, 'run_attempt', side_effect=[CI, RELEASE]),
              patch.object(recorder, 'list_items', side_effect=[[], [ARTIFACT]]),
              patch.object(recorder, 'find_ci', return_value=CI) as find):
            self.assertEqual(recorder.match_builds(REPO, REPO_ID, trigger(CI)), [])
            self.assertEqual(recorder.match_builds(REPO, REPO_ID, trigger(RELEASE)), [PLAN])
        find.assert_called_once_with(REPO, REPO_ID, SOURCE)

    def test_publication_finishes_first_and_ci_can_pass_much_later(self):
        with (patch.object(recorder, 'run_attempt', side_effect=[RELEASE, CI]),
              patch.object(recorder, 'list_items', return_value=[ARTIFACT]),
              patch.object(recorder, 'find_ci', return_value=None),
              patch.object(recorder, 'api', return_value=RELEASE) as api):
            self.assertEqual(recorder.match_builds(REPO, REPO_ID, trigger(RELEASE)), [])
            self.assertEqual(recorder.match_builds(REPO, REPO_ID, trigger(CI)), [PLAN])
        api.assert_called_once_with(REPO, 'actions/runs/40')

    def test_ci_completion_finds_every_successful_publication_of_the_source(self):
        replay = dict(RELEASE, id=41, event='workflow_dispatch', head_sha=NEWER)
        second = dict(ARTIFACT, id=51, workflow_run=dict(ARTIFACT['workflow_run'], id=41, head_sha=NEWER))
        with (patch.object(recorder, 'run_attempt', return_value=CI),
              patch.object(recorder, 'list_items', return_value=[ARTIFACT, second]),
              patch.object(recorder, 'api', side_effect=[RELEASE, replay])):
            self.assertEqual(recorder.match_builds(REPO, REPO_ID, trigger(CI)), [
                PLAN, dict(PLAN, publication_id=41, artifact_id=51),
            ])

    def test_replay_matches_the_published_source_instead_of_its_dispatch_revision(self):
        replay = dict(RELEASE, head_sha=NEWER, event='workflow_dispatch')
        artifact = dict(ARTIFACT, workflow_run=dict(ARTIFACT['workflow_run'], head_sha=NEWER))
        with (patch.object(recorder, 'run_attempt', return_value=replay),
              patch.object(recorder, 'list_items', return_value=[artifact]),
              patch.object(recorder, 'find_ci', return_value=CI) as find):
            self.assertEqual(recorder.match_builds(REPO, REPO_ID, trigger(replay)), [PLAN])
        find.assert_called_once_with(REPO, REPO_ID, SOURCE)

    def test_fork_and_failed_completion_are_rejected_before_lookups(self):
        with patch.object(recorder, 'run_attempt') as run:
            for event in (trigger(CI, head_repository={'id': 999}), trigger(CI, conclusion='failure'),
                          trigger(CI, head_branch='topic')):
                self.assertEqual(recorder.match_builds(REPO, REPO_ID, event), [])
        run.assert_not_called()

    def test_pull_request_artifact_and_wrong_push_source_are_ignored(self):
        for run in (dict(RELEASE, event='pull_request'), dict(RELEASE, head_sha=NEWER)):
            with (patch.object(recorder, 'run_attempt', return_value=CI),
                  patch.object(recorder, 'list_items', return_value=[ARTIFACT]),
                  patch.object(recorder, 'api', return_value=run)):
                self.assertEqual(recorder.match_builds(REPO, REPO_ID, trigger(CI)), [])

    def test_publisher_can_find_an_earlier_passing_ci_attempt_after_a_rerun(self):
        previous = dict(CI, run_attempt=1)
        rerun = dict(CI, conclusion=None, status='queued')
        wrong = dict(CI, head_sha=NEWER)
        with (patch.object(recorder, 'list_items', return_value=[wrong, rerun]),
              patch.object(recorder, 'run_attempt', return_value=previous) as run):
            self.assertEqual(recorder.find_ci(REPO, REPO_ID, SOURCE), previous)
        run.assert_called_once_with(REPO, CI['id'], 1)


class ManifestTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.input = Path(tmp.name) / 'host-test-publication.json'
        self.output = Path(tmp.name) / signing.ASSET
        self.channel = {'channel': 'test', 'commit': SOURCE, 'build': 8, 'release_id': '8-aaaaaaaaaaaa',
                        'artifacts': [{'name': 'agent', 'sha256': '1' * 64}]}
        self.publication = {'sha': SOURCE, 'ref': 'refs/heads/main', 'run_id': '40', 'run_attempt': '1'}
        self.input.write_text(json.dumps(dict(channel=self.channel, publication=self.publication)))
        self.assets = [{'name': 'agent', 'digest': 'sha256:' + '1' * 64}]
        self.ci = CI

    def prepare(self):
        with (patch.object(recorder, 'run_context', return_value={'sha': NEWER}),
              patch.object(recorder, 'verify_publication'),
              patch.object(recorder, 'run_attempt', return_value=self.ci),
              patch.object(recorder, 'release', return_value={'draft': False, 'prerelease': True,
                                                              'assets': self.assets}),
              patch.object(recorder, 'git_commit', return_value=SOURCE)):
            return recorder.prepare_manifest(REPO, REPO_ID, PLAN, self.input, self.output)

    def test_manifest_binds_publisher_and_ci_attempt_with_a_newer_recorder(self):
        self.assertTrue(self.prepare())
        result = json.loads(self.output.read_text())
        self.assertEqual(result['source_sha'], SOURCE)
        self.assertEqual(result['workflow']['sha'], NEWER)
        self.assertEqual(result['publication'], self.publication)
        self.assertEqual((result['ci_run_id'], result['ci_run_attempt']), (30, 2))

    def test_receiving_the_same_build_twice_reuses_the_attested_copy(self):
        existing = b'exact manifest bytes'
        self.assets.append({'name': signing.ASSET, 'digest': 'sha256:' + '2' * 64})
        with (patch.object(recorder, 'download', side_effect=lambda *args: args[-1].write_bytes(existing)),
              patch.object(recorder, 'sha256', return_value='2' * 64),
              patch.object(recorder, 'verify_host_manifest', return_value={'channel': self.channel}),
              patch.object(recorder, 'verify_ci')):
            self.assertFalse(self.prepare())
        self.assertEqual(self.output.read_bytes(), existing)

    def test_rejects_mismatched_archive_bytes_and_wrong_ci(self):
        self.ci = dict(CI, head_sha=NEWER)
        with self.assertRaisesRegex(ValueError, 'CI did not pass'):
            self.prepare()
        self.ci = CI
        self.assets[0]['digest'] = 'sha256:' + '2' * 64
        with self.assertRaisesRegex(ValueError, 'Archived TEST assets differ'):
            self.prepare()

    def test_promotion_accepts_both_workflow_signers_and_checks_new_publication(self):
        with (patch.object(signing, 'verify_manifest', return_value={'publication': self.publication}) as verify,
              patch.object(signing, 'verify_publication') as publication,
              patch.dict(signing.os.environ, GITHUB_REPOSITORY_ID=str(REPO_ID))):
            signing.verify_host_manifest(REPO, self.input, SOURCE)
            self.assertEqual(verify.call_args.args[3], 'release-record.yml')
            publication.assert_called_once_with(REPO, REPO_ID, self.publication, SOURCE)
            self.input.write_text('{}')
            signing.verify_host_manifest(REPO, self.input, SOURCE)
            self.assertEqual(verify.call_args.args[3], 'release.yml')

    def test_publication_checks_the_exact_successful_attempt(self):
        for run in (dict(RELEASE, conclusion='failure'), dict(RELEASE, head_sha=NEWER),
                    dict(RELEASE, head_repository={'id': 999})):
            with (patch.object(signing, 'run_attempt', return_value=run),
                  self.assertRaisesRegex(ValueError, 'publication did not succeed')):
                signing.verify_publication(REPO, REPO_ID, self.publication, SOURCE)


class WorkflowTests(unittest.TestCase):
    def test_only_the_recorder_waits_for_both_completed_runs(self):
        root = Path(__file__).resolve().parents[2] / '.github/workflows'
        publisher = (root / 'release.yml').read_text()
        recorder_workflow = (root / 'release-record.yml').read_text()
        self.assertIn('group: release-publish', publisher)
        self.assertNotIn('record-test:', publisher)
        self.assertIn('workflows: [CI, Release]', recorder_workflow)
        self.assertIn('types: [completed]', recorder_workflow)
        self.assertNotIn('release-publish', recorder_workflow)
        self.assertNotIn('Azure login', recorder_workflow)
        checkouts = recorder_workflow.split('uses: actions/checkout@')[1:]
        self.assertEqual(len(checkouts), 2)
        for checkout in checkouts:
            inputs = checkout.split('      - name:', 1)[0]
            self.assertNotIn('ref:', inputs)
            self.assertNotIn('repository:', inputs)
            self.assertIn('persist-credentials: false', inputs)


if __name__ == '__main__':
    unittest.main()
