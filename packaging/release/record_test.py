"""Match a successful Host TEST publication to CI for its exact source."""
import json
import os
from pathlib import Path
import sys
from urllib.parse import urlencode

from publish_record import archive_tag, tested_assets, verify_ci
from release_record import (
    ASSET, SHA, TEST_EVENTS, api, download, git_commit, release, release_assets,
    run_attempt, run_context, sha256, successful_main_run, verify_host_manifest,
    verify_publication, write_manifest,
)

ARTIFACT_PREFIX = 'host-test-channel-'


def list_items(repo, route, key, **filters):
    page = 1
    while True:
        query = urlencode(dict(filters, per_page=100, page=page))
        items = api(repo, f'{route}?{query}')[key]
        yield from items
        if len(items) < 100:
            return
        page += 1


def find_ci(repo, repo_id, source):
    runs = list_items(repo, 'actions/workflows/ci.yml/runs', 'workflow_runs',
                      head_sha=source, branch='main', event='push')
    for run in runs:
        if run.get('head_sha') != source:
            continue
        # A rerun can change the run's current status. An earlier successful
        # attempt for the same immutable commit is still valid.
        for attempt in range(run['run_attempt'], 0, -1):
            candidate = run if attempt == run['run_attempt'] else run_attempt(repo, run['id'], attempt)
            if successful_main_run(candidate, repo_id, 'ci.yml', {'push'}) and candidate['head_sha'] == source:
                return candidate
    return None


def publication_source(artifact, repo_id):
    name = artifact.get('name', '')
    source = name.removeprefix(ARTIFACT_PREFIX)
    run = artifact.get('workflow_run') or {}
    if (name.startswith(ARTIFACT_PREFIX) and SHA.fullmatch(source)
            and artifact.get('expired') is False and run.get('head_branch') == 'main'
            and run.get('repository_id') == repo_id and run.get('head_repository_id') == repo_id):
        return source
    return None


def match_builds(repo, repo_id, event):
    trigger = event['workflow_run']
    if (event.get('action') != 'completed' or event['repository']['id'] != repo_id
            or (trigger.get('head_repository') or {}).get('id') != repo_id
            or trigger.get('head_branch') != 'main' or trigger.get('conclusion') != 'success'):
        return []
    run = run_attempt(repo, trigger['id'], trigger['run_attempt'])
    eligible_ci = successful_main_run(run, repo_id, 'ci.yml', {'push'})
    eligible_release = successful_main_run(run, repo_id, 'release.yml', TEST_EVENTS)
    if not (eligible_ci or eligible_release):
        return []
    if run['head_sha'] != trigger['head_sha'] or run['event'] != trigger['event']:
        raise ValueError('Workflow completion does not match its recorded attempt')

    if eligible_ci:
        artifacts = list_items(repo, 'actions/artifacts', 'artifacts',
                               name=ARTIFACT_PREFIX + run['head_sha'])
    else:
        artifacts = list_items(repo, f"actions/runs/{run['id']}/artifacts", 'artifacts')

    builds = []
    for artifact in artifacts:
        source = publication_source(artifact, repo_id)
        if source is None:
            continue
        owner = artifact['workflow_run']
        if eligible_ci:
            if source != run['head_sha']:
                continue
            publication = api(repo, f"actions/runs/{int(owner['id'])}")
            ci = run
        else:
            publication = run
            ci = None
        if (owner['id'] != publication['id'] or owner['head_sha'] != publication['head_sha']
                or not successful_main_run(publication, repo_id, 'release.yml', TEST_EVENTS)
                or (publication['event'] == 'push' and publication['head_sha'] != source)):
            continue
        if ci is None:
            ci = find_ci(repo, repo_id, source)
        if ci is not None:
            builds.append(dict(source=source, artifact_id=artifact['id'],
                               publication_id=publication['id'], ci_id=ci['id'],
                               ci_attempt=ci['run_attempt']))
    return builds


def prepare_manifest(repo, repo_id, plan, publication_path, output):
    source = plan['source']
    data = json.loads(publication_path.read_text())
    channel, publication = data['channel'], data['publication']
    if publication['run_id'] != str(plan['publication_id']):
        raise ValueError('TEST metadata does not belong to the selected publication')
    verify_publication(repo, repo_id, publication, source)
    fields = dict(source_sha=source, workflow=run_context(), publication=publication,
                  channel=channel, ci_run_id=plan['ci_id'], ci_run_attempt=plan['ci_attempt'])
    ci = run_attempt(repo, plan['ci_id'], plan['ci_attempt'])
    if not successful_main_run(ci, repo_id, 'ci.yml', {'push'}) or ci['head_sha'] != source:
        raise ValueError('Host CI did not pass for the TEST source')
    tag = archive_tag(fields)
    assets = tested_assets(fields)
    archive = release(repo, tag)
    if not archive or archive['draft'] or not archive['prerelease'] or git_commit(repo, tag) != source:
        raise ValueError('Missing the exact published Host TEST build')
    attached = release_assets(archive)
    if any(attached.get(name) != 'sha256:' + digest for name, digest in assets.items()):
        raise ValueError('Archived TEST assets differ from the published build')
    if ASSET in attached:
        # After a partial publish or duplicate event, recover the exact
        # existing manifest rather than replacing or re-signing it.
        download(repo, tag, ASSET, output)
        if attached[ASSET] != 'sha256:' + sha256(output):
            raise ValueError('Archived TEST manifest does not match its download')
        previous = verify_host_manifest(repo, output, source)
        verify_ci(repo, previous)
        if previous['channel'] != channel:
            raise ValueError('Archived TEST manifest describes different build metadata')
        return False
    write_manifest(output, **fields)
    return True


def output(name, value):
    with Path(os.environ['GITHUB_OUTPUT']).open('a') as stream:
        print(f'{name}={value}', file=stream)


if __name__ == '__main__':
    action, *args = sys.argv[1:]
    repo = os.environ['GITHUB_REPOSITORY']
    repo_id = int(os.environ['GITHUB_REPOSITORY_ID'])
    if action == 'plan':
        event = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_text())
        builds = match_builds(repo, repo_id, event)
        output('ready', json.dumps(bool(builds)))
        output('builds', json.dumps({'include': builds}, separators=(',', ':')))
    elif action == 'manifest':
        plan = json.loads(os.environ['TEST_RECORD_INPUT'])
        attest = prepare_manifest(repo, repo_id, plan, Path(args[0]), Path(args[1]))
        output('attest', json.dumps(attest))
    else:
        raise SystemExit('Unknown TEST record operation')
