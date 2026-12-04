"""Read and verify GitHub TEST records and versioned release assets."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

VERSION = re.compile(r'v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)')
SHA = re.compile(r'[0-9a-f]{40}')
ASSET = 'tested-release-manifest.json'
WEEKLY_ACTOR = 'infra-action-scheduler[bot]'
MAIN_REF = 'refs/heads/main'
TEST_EVENTS = {'push', 'workflow_dispatch'}


def request(url, *, method='GET', data=None, headers=None):
    return urlopen(Request(url, data=data, headers=headers or {}, method=method), timeout=120)


def github_headers():
    return {'Authorization': 'Bearer ' + os.environ['GH_TOKEN'],
            'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28'}


def api(repo, route, *, missing=False, method='GET', payload=None):
    if not re.fullmatch(r'[A-Za-z0-9-]+/[A-Za-z0-9][A-Za-z0-9_.-]*', repo):
        raise ValueError('Invalid GitHub repository name')
    headers = github_headers()
    data = None
    if payload is not None:
        data = json.dumps(payload).encode()
        headers['Content-Type'] = 'application/json'
    try:
        encoded_repo = quote(repo, safe='/')
        with request(f'https://api.github.com/repos/{encoded_repo}/{route}', method=method,
                     data=data, headers=headers) as response:
            return json.load(response)
    except HTTPError as error:
        if missing and error.code == 404:
            return None
        raise


def release(repo, tag):
    return api(repo, f'releases/tags/{quote(tag, safe="")}', missing=True)


def version_tag(value):
    match = VERSION.fullmatch(value)
    if not match:
        raise ValueError('Expected a version in vX.Y.Z or X.Y.Z form')
    return 'v' + '.'.join(match.groups())


def git_commit(repo, tag):
    return api(repo, f'commits/refs/tags/{quote(tag, safe="")}')['sha']


def run_context():
    return {key.lower(): os.environ['GITHUB_' + key]
            for key in ('RUN_ID', 'RUN_ATTEMPT', 'SHA', 'REF')}


def write_manifest(path, **fields):
    path.write_text(json.dumps(dict(schema_version=1, **fields), indent=2) + '\n')


def sha256(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def release_assets(details):
    return {asset['name']: asset['digest'] for asset in details['assets']}


def publish_asset(repo, tag, path, details):
    existing = release_assets(details)
    if path.name in existing:
        if existing[path.name] != 'sha256:' + sha256(path):
            raise ValueError(f'Existing {tag} asset {path.name} has different bytes')
        return
    query = urlencode({'name': path.name})
    encoded_repo = quote(repo, safe='/')
    release_id = quote(str(int(details['id'])), safe='')
    url = f'https://uploads.github.com/repos/{encoded_repo}/releases/{release_id}/assets?{query}'
    headers = github_headers()
    headers.update({'Content-Type': 'application/octet-stream',
                    'Content-Length': str(path.stat().st_size)})
    with path.open('rb') as data, request(url, method='POST', data=data, headers=headers):
        pass


def create_prerelease(repo, tag, source, notes, *, existing_tag=False):
    if existing_tag and git_commit(repo, tag) != source:
        raise ValueError('Version tag moved during TEST publication')
    try:
        return api(repo, 'releases', method='POST', payload={
            'tag_name': tag, 'target_commitish': source, 'name': tag, 'body': notes,
            'prerelease': True, 'make_latest': 'false',
        })
    except HTTPError as error:
        if error.code != 422:
            raise
        # The Host and Llama runtime may create the same source release.
        details = release(repo, tag)
        if not details:
            raise
        return details


def publish_record(repo, source, path):
    tag = 'test-' + source
    details = release(repo, tag)
    if details is None:
        details = create_prerelease(repo, tag, source, f'Qualified TEST publication of {source}.')
    if not details or details['draft'] or not details['prerelease'] or git_commit(repo, tag) != source:
        raise ValueError('Unexpected TEST record release identity')
    # The shared source release can also contain Llama runtime assets.
    if ASSET not in release_assets(details):
        publish_asset(repo, tag, path, details)


def download(repo, tag, asset, destination):
    # Host release downloads are public. Keep credentials off the CDN request.
    encoded_repo = quote(repo, safe='/')
    url = f'https://github.com/{encoded_repo}/releases/download/{quote(tag, safe="")}/{quote(asset, safe="")}'
    with request(url) as response, destination.open('xb') as output:
        shutil.copyfileobj(response, output)


def verify_manifest(repo, path, source, workflow, expected_ref, events, *, require_success=True):
    data = json.loads(path.read_text())
    context = data.get('workflow', {})
    run_id, attempt = context.get('run_id', ''), context.get('run_attempt', '')
    if (data.get('schema_version') != 1 or data.get('source_sha') != source
            or not SHA.fullmatch(source) or context.get('ref') != expected_ref
            or not SHA.fullmatch(context.get('sha', ''))
            or not re.fullmatch(r'[1-9][0-9]*', run_id)
            or not re.fullmatch(r'[1-9][0-9]*', attempt)):
        raise ValueError('Manifest source or workflow identity mismatch')

    run_url = f'https://github.com/{repo}/actions/runs/{run_id}'
    invocation = f'{run_url}/attempts/{attempt}'
    attestations = json.loads(subprocess.check_output((
        'gh', 'attestation', 'verify', str(path), '--repo', repo,
        '--signer-workflow', f'{repo}/.github/workflows/{workflow}',
        '--source-ref', expected_ref,
        '--deny-self-hosted-runners', '--format', 'json',
    ), text=True))
    certificates = (item['verificationResult']['signature']['certificate'] for item in attestations)
    if not any(cert.get('runInvocationURI', '').casefold() == invocation.casefold()
               and cert.get('sourceRepositoryDigest') == context['sha'] for cert in certificates):
        raise ValueError('Attestation does not belong to the recorded workflow run attempt')

    qualified = run_attempt(repo, run_id, attempt)
    if (qualified['path'].split('@', 1)[0] != f'.github/workflows/{workflow}'
            or qualified['head_sha'] != context['sha'] or qualified['event'] not in events
            or (require_success and qualified['conclusion'] != 'success')):
        raise ValueError('Recorded TEST workflow attempt did not succeed')
    return data


def run_attempt(repo, run_id, attempt):
    run_segment = quote(str(int(run_id)), safe='')
    attempt_segment = quote(str(int(attempt)), safe='')
    return api(repo, f'actions/runs/{run_segment}/attempts/{attempt_segment}')


def successful_main_run(run, repo_id, workflow, events):
    return (run.get('path', '').split('@', 1)[0] == f'.github/workflows/{workflow}'
            and run.get('event') in events and run.get('head_branch') == 'main'
            and (run.get('repository') or {}).get('id') == repo_id
            and (run.get('head_repository') or {}).get('id') == repo_id
            and SHA.fullmatch(run.get('head_sha') or '') is not None
            and run.get('status') == 'completed' and run.get('conclusion') == 'success')


def verify_publication(repo, repo_id, publication, source):
    run_id, attempt = publication.get('run_id', ''), publication.get('run_attempt', '')
    if (publication.get('ref') != MAIN_REF or not SHA.fullmatch(publication.get('sha') or '')
            or not re.fullmatch(r'[1-9][0-9]*', run_id)
            or not re.fullmatch(r'[1-9][0-9]*', attempt)):
        raise ValueError('Invalid TEST publication workflow identity')
    run = run_attempt(repo, run_id, attempt)
    if (not successful_main_run(run, repo_id, 'release.yml', TEST_EVENTS)
            or run['head_sha'] != publication['sha']
            or (run['event'] == 'push' and run['head_sha'] != source)):
        raise ValueError('Recorded publication did not succeed for the TEST source')


def verify_host_manifest(repo, path, source):
    if 'publication' not in json.loads(path.read_text()):
        return verify_manifest(repo, path, source, 'release.yml', MAIN_REF, TEST_EVENTS)
    # Once the trusted workflow signs, a subsequent upload failure must not
    # invalidate that signature or prevent repairing an immutable attachment.
    data = verify_manifest(repo, path, source, 'release-record.yml', MAIN_REF,
                           {'workflow_run'}, require_success=False)
    verify_publication(repo, int(os.environ['GITHUB_REPOSITORY_ID']), data['publication'], source)
    return data


def verified_record(repo, source):
    tag = 'test-' + source
    details = release(repo, tag)
    if not details or details['draft'] or not details['prerelease'] or git_commit(repo, tag) != source:
        raise ValueError(f'Missing durable TEST record {tag}')
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / ASSET
        download(repo, tag, ASSET, path)
        return verify_host_manifest(repo, path, source)


def promotion_notes(body, previous, version, source, *, digest=None):
    repo = os.environ['GITHUB_REPOSITORY']
    actor = os.environ['GITHUB_ACTOR']
    trigger = 'weekly' if actor == WEEKLY_ACTOR else actor
    run_url = f"https://github.com/{repo}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
    time = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    fields = {'pointer': 'prod', 'from': previous, 'to': version, 'source_sha': source,
              'test_record': 'test-' + source, 'trigger': trigger, 'run_url': run_url, 'time': time}
    if digest:
        fields['digest'] = digest
    block = '\n'.join(f'{key}: {value}' for key, value in fields.items())
    prefix = body.rstrip() + '\n\n' if body.strip() else ''
    return f'{prefix}```hypermesh-promotion\n{block}\n```\n'
