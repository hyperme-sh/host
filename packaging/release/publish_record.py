"""Publish the Host TEST archive record and authorize its version promotion."""
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from urllib.parse import quote

from release_record import (
    ASSET, api, create_prerelease, download, git_commit, promotion_notes, publish_asset,
    publish_record, release, release_assets, run_attempt, sha256, verified_record,
    verify_host_manifest, version_tag,
)

def publish(repo, path):
    tested = json.loads(path.read_text())
    source = tested['source_sha']
    tag = archive_tag(tested)
    details = release(repo, tag)
    if not details or details['draft'] or not details['prerelease'] or git_commit(repo, tag) != source:
        raise ValueError('Missing the exact published Host TEST build')
    publish_asset(repo, tag, path, details)
    publish_record(repo, source, path)


def archive_tag(tested):
    source = tested['source_sha']
    channel = tested['channel']
    build = channel['build']
    if (not re.fullmatch(r'[0-9a-f]{40}', source)
            or type(build) is not int or build < 1 or channel['release_id'] != f'{build}-{source[:12]}'):
        raise ValueError('Invalid Host TEST archive identity')
    return f'test-{build}-{source[:12]}'



def tested_assets(record):
    channel = record['channel']
    if channel['channel'] != 'test' or channel['commit'] != record['source_sha']:
        raise ValueError('TEST channel metadata does not match the signed record')
    assets = {}
    for asset in channel['artifacts']:
        name, digest = asset['name'], asset['sha256']
        if (not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]*', name)
                or not re.fullmatch(r'[0-9a-f]{64}', digest) or name in assets):
            raise ValueError('Malformed TEST artifact entry')
        assets[name] = digest
    if not assets:
        raise ValueError('No TEST artifacts recorded')
    return assets


def verify_ci(repo, tested):
    ci = run_attempt(repo, tested['ci_run_id'], tested['ci_run_attempt'])
    if (ci['path'].split('@', 1)[0] != '.github/workflows/ci.yml'
            or ci['event'] != 'push' or ci['head_branch'] != 'main'
            or ci['head_sha'] != tested['source_sha'] or ci['conclusion'] != 'success'):
        raise ValueError('Recorded Host CI attempt did not pass for the TEST source')


def candidate(repo, tag, source):
    tag = version_tag(tag)
    if git_commit(repo, tag) != source:
        raise ValueError('Version tag does not point at this source')
    tested = verified_record(repo, source)
    verify_ci(repo, tested)
    details = release(repo, tag)
    if details and not details['prerelease']:
        raise ValueError('Existing stable Host release is historical')
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        manifest = directory / ASSET
        download(repo, 'test-' + source, ASSET, manifest)
        if not details:
            details = create_prerelease(repo, tag, source, f'Host TEST downloads for {source}.',
                                        existing_tag=True)
        if details['draft'] or not details['prerelease']:
            raise ValueError('Expected a published versioned TEST prerelease')
        archive = archive_tag(tested)
        for name, digest in tested_assets(tested).items():
            asset = directory / ('tested-' + name)
            download(repo, archive, name, asset)
            if sha256(asset) != digest:
                raise ValueError(f'Archived TEST asset {name} differs from the signed manifest')
            publish_asset(repo, tag, asset, details)
        # Add the signed manifest only after all of its TEST assets exist.
        publish_asset(repo, tag, manifest, details)


def admit(repo, version, ref, source):
    tag = version_tag(version)
    if ref != f'refs/tags/{tag}' or git_commit(repo, tag) != source:
        raise ValueError('Dispatch ref must be the existing version tag selected for promotion')
    details = release(repo, tag)
    if not details or details['draft'] or not details['prerelease']:
        raise ValueError(f'{tag} has no TEST prerelease')
    tested = verified_record(repo, source)
    verify_ci(repo, tested)
    assets = release_assets(details)
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / ASSET
        download(repo, tag, ASSET, path)
        copy = verify_host_manifest(repo, path, source)
        if copy != tested or assets.get(ASSET) != 'sha256:' + sha256(path):
            raise ValueError('Versioned manifest does not match the durable TEST record')
    for name, digest in tested_assets(tested).items():
        if assets.get('tested-' + name) != 'sha256:' + digest:
            raise ValueError(f'Versioned TEST asset {name} differs from the signed manifest')


def finalize_release(repo, tag, source, transition):
    previous = version_tag(transition.read_text().strip())[1:]
    details = release(repo, tag)
    body = details['body'] or ''
    transition_fields = f'\nfrom: {previous}\nto: {tag[1:]}\nsource_sha: {source}\n'
    blocks = re.findall(r'```hypermesh-promotion\n(.*?)```', body, flags=re.DOTALL)
    recorded = any(transition_fields in block and '\ndigest:' not in block for block in blocks)

    # The production signer calls this only after publishing the channel and assets.
    payload = {'prerelease': False, 'make_latest': 'true'}
    if previous != tag[1:] and not recorded:
        payload['body'] = promotion_notes(body, previous, tag[1:], source)
    release_id = quote(str(int(details['id'])), safe='')
    api(repo, f'releases/{release_id}', method='PATCH', payload=payload)


if __name__ == '__main__':
    action, *args = sys.argv[1:]
    repo = os.environ['GITHUB_REPOSITORY']
    source = os.environ['GITHUB_SHA']
    if action == 'publish':
        publish(repo, Path(args[0]))
    elif action == 'candidate':
        candidate(repo, args[0], source)
    elif action == 'admit':
        admit(repo, args[0], os.environ['GITHUB_REF'], source)
    elif action == 'note':
        finalize_release(repo, args[0], source, Path(args[1]))
    else:
        raise SystemExit('Unknown release operation')
