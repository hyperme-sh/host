#!/usr/bin/env python3
import base64
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

spec = importlib.util.spec_from_file_location(
    "promotion", Path(__file__).with_name("promotion.py")
)
promotion = importlib.util.module_from_spec(spec)
spec.loader.exec_module(promotion)

find_spec = importlib.util.spec_from_file_location(
    "find_test_record", Path(__file__).with_name("find_test_record.py")
)
find_test_record = importlib.util.module_from_spec(find_spec)
find_spec.loader.exec_module(find_test_record)

upstream_spec = importlib.util.spec_from_file_location(
    "upstream_verify", Path(__file__).with_name("upstream_verify.py")
)
upstream_verify = importlib.util.module_from_spec(upstream_spec)
upstream_spec.loader.exec_module(upstream_verify)

reuse_spec = importlib.util.spec_from_file_location(
    "validate_proof_reuse", Path(__file__).with_name("validate-proof-reuse.py")
)
validate_proof_reuse = importlib.util.module_from_spec(reuse_spec)
reuse_spec.loader.exec_module(validate_proof_reuse)


class PortableImages(unittest.TestCase):
    def test_variant_identity(self):
        script = str(Path(__file__).with_name("variants.sh"))
        source = "b" * 40
        digest = "sha256:" + "a" * 64
        stub = r"""
        gh() { printf '{"source_sha":"%s"}' "$source_sha"; }
        docker() {
          if [[ "$3" == create ]]; then
            [[ "$4" == --prefer-index=false && "$6" == "$repo:v0.1.8-vulkan.42" && "$7" == "$repo@$VULKAN_DIGEST" ]]
            return
          fi
          if [[ "$4" == --raw ]]; then
            printf '{"config":{"digest":"%s"}}' "$CPU_DIGEST"
          else
            printf '{"os":"linux","architecture":"%s","config":{"Labels":{"sh.hyperme.runtime.backend":"%s","org.opencontainers.image.revision":"%s"}}}' "${WRONG_ARCH:-$arch}" "$backend" "$source_sha"
          fi
        }
        source "$1" "$3" "$2" v0.1.8
        """
        env = dict(os.environ, GITHUB_RUN_NUMBER="42", CPU_DIGEST=digest, ROCM_DIGEST=digest, VULKAN_DIGEST=digest)
        cmd = ["bash", "-c", stub, "_", script, source]
        self.assertEqual(json.loads(subprocess.check_output(cmd + ["prod"], env=env)), {})
        images = json.loads(subprocess.check_output(cmd + ["test"], env=env))
        self.assertEqual(set(images), {"llama-cpp-cpu", "llama-cpp-vulkan", "hip-rocm"})
        self.assertEqual(images["llama-cpp-vulkan"]["channel"],
                         "ghcr.io/hyperme-sh/llama-runtime:v0.1.8-vulkan.42")
        self.assertEqual(images["llama-cpp-vulkan"]["moving_channel"],
                         "ghcr.io/hyperme-sh/llama-runtime:latest-vulkan")
        self.assertNotIn("channel", images["llama-cpp-cpu"])
        bad = subprocess.run(cmd + ["test"], env=dict(env, WRONG_ARCH="wrong"), capture_output=True)
        self.assertNotEqual(bad.returncode, 0)


class RegistryTagHelpers(unittest.TestCase):
    def test_remote_config_digest_parses_raw_oci_manifest(self):
        registry = (Path(__file__).with_name("registry-tags.sh")).read_text()
        sign = (Path(__file__).with_name("sign-image.sh")).read_text()
        self.assertIn("validate-proof-reuse.py", sign)
        self.assertIn('"inspect", "--raw"', registry)
        self.assertIn('obj.get("config", {}).get("digest")', registry)
        self.assertIn("inspect --raw", sign)
        self.assertIn('platform_digest=$digest', sign)
        self.assertIn('--arg platform "$platform_digest"', sign)
        self.assertIn('platform_digest:$platform', sign)
        self.assertIn("jq -er '.config.digest'", sign)
        self.assertNotIn("Manifest.Config.Digest", registry)


class ProofReuseValidation(unittest.TestCase):
    def test_legacy_prod_channel_proof_may_be_reused(self):
        version = "v0.1.8"
        source = "a" * 40
        image = "sha256:" + "b" * 64
        legacy = {
            "schema": 1,
            "channel": "ghcr.io/hyperme-sh/llama-runtime:prod",
            "version": version,
            "source_sha": source,
            "image_id": image,
        }
        self.assertTrue(
            validate_proof_reuse.manifest_compatible(legacy, "prod", version, source, image)
        )

        platform = "sha256:" + "d" * 64
        signed = dict(legacy, platform_digest=platform)
        compatible = validate_proof_reuse.manifest_compatible
        self.assertTrue(compatible(signed, "prod", version, source, image, platform))
        self.assertFalse(compatible(signed, "prod", version, source, image, image))

    def test_reused_prod_proof_must_match_identity(self):
        manifest = {
            "schema": 1,
            "channel": "ghcr.io/hyperme-sh/llama-runtime:prod",
            "version": "v0.1.8",
            "source_sha": "a" * 40,
            "image_id": "sha256:" + "c" * 64,
        }
        self.assertFalse(
            validate_proof_reuse.manifest_compatible(
                manifest, "prod", "v0.1.8", "a" * 40, "sha256:" + "b" * 64
            )
        )

    def test_cli_reads_manifest_from_stdin(self):
        manifest = json.dumps(
            {
                "schema": 1,
                "channel": "ghcr.io/hyperme-sh/llama-runtime:prod",
                "version": "v0.1.0",
                "source_sha": "d" * 40,
                "image_id": "sha256:" + "e" * 64,
            }
        )
        proc = subprocess.run(
            [
                "python3",
                str(Path(__file__).with_name("validate-proof-reuse.py")),
                "prod",
                "v0.1.0",
                "d" * 40,
                "sha256:" + "e" * 64,
            ],
            input=manifest,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)


class LlamaCommitVerify(unittest.TestCase):
    def test_matching_commit_passes(self):
        sha = "a" * 40
        upstream_verify.assert_llama_commit_matches(sha, sha.upper())

    def test_mismatch_fails(self):
        documented = "a" * 40
        actual = "b" * 40
        with self.assertRaises(SystemExit) as ctx:
            upstream_verify.assert_llama_commit_matches(actual, documented)
        self.assertEqual(ctx.exception.code, 1)

    def test_invalid_llama_ref_rejected(self):
        with self.assertRaises(SystemExit):
            upstream_verify.validate_llama_ref("v0.5.0;rm -rf /")

    def test_jetson_build_uses_documented_jetpack_base(self):
        workload = Path(__file__).resolve().parents[2] / "deploy/agx/workload"
        base = upstream_verify.parse_dockerfile_base_image(
            (workload / "Dockerfile").read_text()
        )
        self.assertIn(base, (workload / "README.md").read_text().splitlines())

    def test_dockerfile_base_must_stay_tag_based(self):
        text = "FROM nvcr.io/nvidia/cuda:13.2.1-devel-ubuntu24.04\n"
        self.assertEqual(
            upstream_verify.parse_dockerfile_base_image(text),
            "nvcr.io/nvidia/cuda:13.2.1-devel-ubuntu24.04",
        )
        with self.assertRaises(SystemExit):
            upstream_verify.parse_dockerfile_base_image(
                "FROM nvcr.io/nvidia/cuda:13.2.1-devel-ubuntu24.04@sha256:deadbeef\n"
            )


    def test_dockerfile_base_requires_exact_cuda_registry_and_repository(self):
        for reference in ("nvcr.io.example.invalid/nvidia/cuda:13.2.1-devel-ubuntu24.04",
                          "nvcr.io/other/cuda:13.2.1-devel-ubuntu24.04"):
            with self.subTest(reference=reference), self.assertRaises(SystemExit):
                upstream_verify.parse_dockerfile_base_image(f"FROM {reference}\n")


class PublishSourceContract(unittest.TestCase):
    def test_build_uses_the_verified_llama_commit(self):
        packaging = Path(__file__).resolve().parent
        root = packaging.parent.parent
        dockerfile = (root / "deploy/agx/workload/Dockerfile").read_text()
        configure = dockerfile.split("&& cmake -S llama.cpp -B build", 1)[1].split("&& cmake --build", 1)[0]
        self.assertEqual([arg for arg in configure.split() if arg.startswith("-DGGML_NATIVE=")],
                         ["-DGGML_NATIVE=OFF"])
        self.assertIn("-DGGML_CUDA=ON", configure)
        self.assertIn('-DCMAKE_CUDA_ARCHITECTURES="87;110"', dockerfile)
        self.assertIn("--target llama-server llama-bench", dockerfile)
        publish = (packaging / "publish-test.sh").read_text()
        self.assertIn('--build-arg "LLAMA_CPP_COMMIT=${llama_cpp_commit}"', publish)
        self.assertIn(
            f"ARG LLAMA_CPP_COMMIT={(packaging / 'LLAMA_CPP_COMMIT').read_text().strip()}",
            dockerfile.splitlines(),
        )
        clone = dockerfile.index('git clone --depth 1 --branch "${LLAMA_CPP_REF}"')
        verify = dockerfile.index('&& test "$(git -C llama.cpp rev-parse HEAD)" = "${LLAMA_CPP_COMMIT}"')
        compile_source = dockerfile.index("&& cmake -S llama.cpp")
        self.assertLess(clone, verify)
        self.assertLess(verify, compile_source)

    def test_promotion_uses_version_tag_before_registry_credentials(self):
        root = Path(__file__).resolve().parents[2]
        workflow = (root / ".github/workflows/sign-runtime-prod.yml").read_text()
        promote = workflow.split("\n  promote:\n", 1)[1]
        condition = promote.split("    if: >-", 1)[1].split("    runs-on:", 1)[0]
        self.assertIn("startsWith(github.ref, 'refs/tags/v') &&", condition)
        checkout = promote.split("      - name: Checkout version tag dispatch commit", 1)[1]
        checkout, verify = checkout.split("      - name: Verify version tag dispatch checkout", 1)
        self.assertIn("ref: ${{ github.sha }}", checkout)
        self.assertIn("fetch-depth: 0", checkout)
        pre_login = verify.split("      - name: Log in to GHCR", 1)[0]
        self.assertIn('[ "$GITHUB_REF" != "refs/tags/$VERSION" ]', pre_login)
        self.assertIn('[ "$(git rev-parse HEAD)" != "$GITHUB_SHA" ]', pre_login)


class PromotionContract(unittest.TestCase):
    def test_production_tags_follow_registry_and_signed_source_checks(self):
        packaging = Path(__file__).resolve().parent
        script = (packaging / "promote.sh").read_text()
        checks = script.split('ensure_version_image "$GHCR_IMAGE:$to_tag"', 1)[0]
        writes = script.split('ensure_version_image "$GHCR_IMAGE:$to_tag"', 1)[1]
        self.assertNotIn("ACR_", script)
        self.assertIn(
            'verify_same_digest "$digest" "$GHCR_IMAGE:$record"',
            checks,
        )
        self.assertIn('merge-base --is-ancestor "$SOURCE_SHA" HEAD', checks)
        self.assertIn('gh attestation verify "oci://$GHCR_IMAGE@$digest"', checks)
        self.assertIn('--signer-workflow "$repo/.github/workflows/llama-runtime.yml"', checks)
        self.assertIn('--source-ref "$1"', checks)
        self.assertIn('--source-digest "$SOURCE_SHA"', checks)
        self.assertIn('verify_provenance refs/heads/main', checks)
        self.assertIn('ls-remote --tags origin "$tag_ref" "${tag_ref}^{}"', checks)
        self.assertIn('$2 == ref "^{}" { peeled = $1 }', checks)
        self.assertIn('[[ -n "$tag_commit" && "$tag_commit" != "$SOURCE_SHA" ]]', checks)
        self.assertIn('verify_provenance "$tag_ref"', checks)
        self.assertIn('PROMOTE_SOURCE_SHA:?set', checks)
        self.assertIn('--commit "$SOURCE_SHA" --status success', checks)
        self.assertIn('runtime_inputs_current "$root" "$SOURCE_SHA"', checks)
        self.assertIn('resolve_registry_ref_for_digest "$digest"', checks)
        self.assertIn('$GHCR_IMAGE:latest', checks)
        self.assertIn('$GHCR_IMAGE:test', checks)
        self.assertIn('sign-image.sh" prod "$to_tag" "$SOURCE_SHA" "$digest"', checks)
        self.assertIn('ensure_version_image "$GHCR_IMAGE:$to_tag"', script)
        self.assertNotIn('-t "$GHCR_IMAGE:prod"', script)
        self.assertLess(writes.index('verify_same_digest "$digest"'), writes.index('publish_runtime_pointer prod "$pointer"'))

    def test_production_mirror_has_its_own_credential_and_verifies_ghcr_first(self):
        root = Path(__file__).resolve().parents[2]
        publisher = (root / ".github/workflows/sign-runtime-prod.yml").read_text()
        canonical, mirror_job = publisher.split("\n  mirror:\n", 1)
        self.assertNotIn("ACR_", canonical)
        self.assertNotIn("HYPERMESH_HOST_RUNTIME_PROD_CLIENT_ID", canonical)
        self.assertIn("Record PROD channel checkpoint", canonical)
        self.assertIn("needs: promote", mirror_job)
        self.assertIn("digest: ${{ needs.promote.outputs.digest }}", mirror_job)
        self.assertIn("uses: hyperme-sh/host/.github/workflows/llama-runtime-mirror-prod.yml@26a1e53389ddfac50ce92c0baf820df05811ab51\n", mirror_job)

        mirror = (root / ".github/workflows/llama-runtime-mirror-prod.yml").read_text()
        self.assertIn("github.event_name == 'workflow_dispatch'", mirror)
        self.assertIn("github.workflow_ref == format('hyperme-sh/host/.github/workflows/llama-runtime-promote.yml@{0}', github.ref)", mirror)
        self.assertIn("client-id: ${{ vars.HYPERMESH_HOST_RUNTIME_PROD_CLIENT_ID }}", mirror)
        self.assertIn('resolve_registry_ref_for_digest "$IMAGE_DIGEST"', mirror)
        self.assertIn('$GHCR_IMAGE:prod', mirror)
        ensure_version = mirror.index('ensure_version_image "$ACR_IMAGE:$IMAGE_VERSION"')
        verify_target = mirror.index('verify_same_digest "$IMAGE_DIGEST" "$ACR_IMAGE:$IMAGE_VERSION"')
        self.assertLess(ensure_version, verify_target)
        self.assertNotIn('-t "$ACR_IMAGE:prod"', mirror)
        self.assertNotIn('docker buildx imagetools create', mirror)

    def test_test_publish_attests_the_reported_digest(self):
        root = Path(__file__).resolve().parents[2]
        workflow = (root / ".github/workflows/llama-runtime.yml").read_text()
        publisher = workflow.split("  installed-host-proof:", 1)[1]
        self.assertIn("startsWith(github.ref, 'refs/tags/v')", publisher.split("  test-mirror:", 1)[0])
        self.assertIn("attestations: write", publisher)
        self.assertIn("if: github.ref == 'refs/heads/main'", publisher)
        self.assertIn("subject-digest: ${{ needs.test-publish.outputs.digest }}", publisher)
        self.assertIn("record-test.sh", publisher)

    def test_minor_line_blocks_new_minor(self):
        self.assertFalse(promotion.minor_line_allows("v0.1.9", "v0.2.0"))

    def test_minor_line_allows_forward_patch(self):
        self.assertTrue(promotion.minor_line_allows("v0.1.2", "v0.1.5"))

    def test_hypermesh_promotion_block(self):
        block = promotion.hypermesh_promotion_block(
            pointer="prod",
            from_version="v0.1.0",
            to_version="v0.1.1",
            source_sha="a" * 40,
            test_record="test-" + "b" * 40,
            trigger="weekly",
            run_url="https://example.test/runs/1",
            time_utc="2026-11-29T12:00:00Z",
            digest="sha256:" + "c" * 64,
        )
        self.assertIn("```hypermesh-promotion", block)
        self.assertIn("test_record: test-" + "b" * 40, block)
        self.assertIn("digest: sha256:", block)


class RecordVersion(unittest.TestCase):
    def test_record_version_exact(self):
        body = "version: v0.1.1\nsource_sha: abc\n"
        self.assertEqual(find_test_record.record_version(body), "v0.1.1")
        self.assertNotEqual(find_test_record.record_version("version: v0.1.10\n"), "v0.1.1")


class CurrentProdRelease(unittest.TestCase):
    @mock.patch.object(promotion, "repository_slug", return_value="hyperme-sh/host")
    @mock.patch.object(promotion.subprocess, "check_output")
    def test_current_prod_in_an_older_page(self, check_output, _repo):
        unrelated = {
            "tag_name": "test-abc", "body": None, "draft": False, "prerelease": True,
        }
        previous_prod = {
            "tag_name": "v0.1.0",
            "body": "promo\n```hypermesh-promotion\npointer: prod\nto: 0.1.0\ndigest: sha256:" + "c" * 64 + "\n```\n",
            "draft": False,
            "prerelease": False,
        }
        # The native Host publisher can keep the GitHub release as a prerelease.
        runtime_on_host_prerelease = dict(previous_prod, prerelease=True)
        host_blob_only = dict(previous_prod, tag_name="v0.9.0",
                             body="```hypermesh-promotion\npointer: prod\nto: 0.9.0\n```")
        check_output.return_value = json.dumps([[unrelated] * 100, [runtime_on_host_prerelease, host_blob_only]])
        self.assertEqual(promotion.current_prod_from_releases(), "v0.1.0")
        check_output.assert_called_once_with(
            ["gh", "api", "repos/hyperme-sh/host/releases", "--paginate", "--slurp"],
            text=True,
        )

    @mock.patch.object(promotion, "repository_slug", return_value="hyperme-sh/host")
    @mock.patch.object(promotion.subprocess, "check_output", return_value="[[]]")
    def test_first_promotion_requires_a_successful_empty_lookup(self, _output, _repo):
        self.assertIsNone(promotion.current_prod_from_releases())

    @mock.patch.object(promotion, "repository_slug", return_value="hyperme-sh/host")
    @mock.patch.object(promotion.subprocess, "check_output")
    def test_failed_pagination_aborts(self, check_output, _repo):
        check_output.side_effect = subprocess.CalledProcessError(1, "gh", output="[[]]")
        with self.assertRaises(subprocess.CalledProcessError):
            promotion.current_prod_from_releases()


class PublishChannelContract(unittest.TestCase):
    def test_semver_publication_is_bound_before_generating_the_host_proof(self):
        packaging = Path(__file__).resolve().parent
        script = (packaging / "publish-test.sh").read_text()
        workflow = (packaging.parents[1] / ".github/workflows/llama-runtime.yml").read_text()
        self.assertIn("push-by-digest=true", script)
        self.assertIn("publish_main_immutable", script)
        self.assertNotIn("publish_main_immutable_and_latest", script)
        self.assertIn("require_signed_test_admission", script)
        self.assertIn("assert_version_tag_matches_version_file", layout := (packaging / "layout.sh").read_text())
        pre_build_tags = script.split("refs/tags/v*)", 1)[1].split("docker buildx build", 1)[0]
        self.assertLess(pre_build_tags.index("require_signed_test_admission"), pre_build_tags.index("reuse_existing_immutable_digest"))
        self.assertLess(
            script.index("reuse_existing_immutable_digest"),
            script.index("docker buildx build"),
        )
        self.assertIn('verify_test_attestation "$digest" refs/heads/main', script)
        advance = (packaging / "advance-test.sh").read_text()
        self.assertIn("advance_main_latest", advance)
        self.assertIn('ensure_version_image "$version_ref"', script)
        post_build = script.split('if [[ ! "$digest" =~ ^sha256:', 1)[1]
        tags_case = post_build[post_build.index("  refs/tags/v*)") : post_build.index("  refs/heads/main)")]
        self.assertLess(
            tags_case.index("publish_main_immutable"),
            tags_case.index('ensure_version_image "$version_ref"'),
        )
        self.assertIn('verify_source "$digest"', script)
        test_publish = workflow.split("  test-publish:", 1)[1].split("\n  evidence:", 1)[0]
        self.assertIn("publish-test.sh", test_publish)
        self.assertIn("GH_TOKEN: ${{ github.token }}", test_publish)
        registry, proof = workflow.split("  installed-host-proof:", 1)
        self.assertNotIn("record-test.sh", registry)
        self.assertIn("startsWith(github.ref, 'refs/tags/v')", proof.split("  test-mirror:", 1)[0])
        self.assertIn("needs: [version, test-publish, cpu, vulkan, rocm, metal]", proof)
        self.assertIn("record-test.sh", proof)
        self.assertIn("if: github.ref == 'refs/heads/main'", proof)


    def test_version_tag_can_reuse_a_main_attestation_for_the_same_source(self):
        layout = Path(__file__).with_name("layout.sh")
        runner = """
        source "$1"
        GHCR_IMAGE=ghcr.io/hyperme-sh/llama-runtime
        gh() {
          printf '%s\\n' "$*"
          [[ "${!#}" == refs/heads/main ]]
        }
        verify_test_attestation "$2" refs/tags/v0.1.0 "$3"
        """
        digest = "sha256:" + "a" * 64
        source = "b" * 40
        calls = subprocess.check_output(["bash", "-c", runner, "test", str(layout), digest, source], text=True)
        first, fallback = calls.splitlines()
        self.assertTrue(first.endswith("--source-ref refs/tags/v0.1.0"))
        self.assertTrue(fallback.endswith("--source-ref refs/heads/main"))
        for call in (first, fallback):
            self.assertIn(f"oci://ghcr.io/hyperme-sh/llama-runtime@{digest}", call)
            self.assertIn(f"--source-digest {source}", call)

    def test_superseded_main_build_still_signs_before_skipping_moving_channel(self):
        advance = (Path(__file__).resolve().parent / "advance-test.sh").read_text()
        sign = advance.index("sign-image.sh")
        skip = advance.index("skip_if_superseded")
        retain = advance.index("retain_test_without_publication_unless_main_tip")
        pointer = advance.index("publish_runtime_pointer")
        self.assertLess(sign, skip)
        self.assertLess(sign, retain)
        self.assertLess(retain, pointer)

    def test_moving_tags_require_current_inputs_and_the_signed_image_identity(self):
        packaging = Path(__file__).resolve().parent
        layout = (packaging / "layout.sh").read_text()
        advance = (packaging / "advance-test.sh").read_text()
        publisher = (packaging / "publish-test.sh").read_text()
        workflow = (packaging.parents[1] / ".github/workflows/llama-runtime.yml").read_text()
        immutable_check = advance.index('immutable_revision_tag "$SOURCE_SHA"')
        sign_step = advance.index('sign-image.sh" test "$version_tag"')
        skip_superseded = advance.index("\nskip_if_superseded")
        main_tip = advance.index("retain_test_without_publication_unless_main_tip")
        pointer_publish = advance.index('publish_runtime_pointer test "$pointer"')
        latest = advance.index("advance_main_latest")
        self.assertLess(immutable_check, sign_step)
        self.assertLess(sign_step, skip_superseded)
        self.assertLess(skip_superseded, main_tip)
        self.assertLess(main_tip, pointer_publish)
        self.assertLess(pointer_publish, latest)
        before_moving = advance.split("publish_runtime_pointer", 1)[0]
        self.assertNotIn("published=true", before_moving)
        self.assertNotIn("advance_main_latest", before_moving)
        self.assertIn('repos/$repo/contents/runtime-channels/$channel.json', layout)
        self.assertIn('diff --quiet "$source_sha" "$main" -- "${runtime_paths[@]}"', layout)
        self.assertLess(immutable_check, advance.index('sign-image.sh" test "$version_tag"'))
        sign = (packaging / "sign-image.sh").read_text()
        self.assertLess(sign.index('--detach-sign "$proof_dir/signed-input"'), sign.index('gh release upload "$record" "$proof_dir/$asset.sig"'))
        self.assertIn("prod) asset=llama-runtime-prod-image.json", sign)
        self.assertIn("registry_channel=latest", sign)
        self.assertIn('--label "org.opencontainers.image.revision=$SOURCE_SHA"', publisher)
        self.assertNotIn('-t "$GHCR_IMAGE:test"', publisher)
        self.assertLess(workflow.index("Attest the published TEST image"), workflow.index("Record the signed GHCR TEST image"))
        self.assertLess(workflow.index("Record the signed GHCR TEST image"), workflow.index("Sign the image identity and advance TEST"))

    def test_both_registries_verify_without_infra_dispatch(self):
        root = Path(__file__).resolve().parents[2]
        workflow = (root / ".github/workflows/llama-runtime.yml").read_text()
        trigger, jobs = workflow.split("jobs:", 1)
        self.assertIn("branches: [main]", trigger)
        self.assertNotIn("workflow_dispatch:", trigger)
        self.assertIn("tags:", trigger)
        self.assertIn("queue: max", trigger)
        self.assertIn("needs: [version, test-publish, evidence, installed-host-proof]", jobs)
        self.assertIn("bash packaging/llama-runtime/mirror-test-image.sh", jobs)
        self.assertNotIn("repos/FyberLabs/infra/dispatches", jobs)
        self.assertNotIn("INFRA_TEST_DISPATCH_TOKEN", jobs)
        mirror = (Path(__file__).with_name("mirror-test-image.sh")).read_text()
        self.assertLess(mirror.index('ensure_version "$target_ref:$immutable_tag"'), mirror.index('copy "$target_ref:latest"'))
        self.assertIn('refs/tags/v*', mirror)
        self.assertLess(mirror.index('TEST_PROOF_READY'), mirror.index('copy "$target_ref:latest"'))
        self.assertLess(mirror.index('copy "$source_ref:latest"'), mirror.index('advanced=true'))


    def test_channel_workflows_have_distinct_histories_and_serialize_writes(self):
        root = Path(__file__).resolve().parents[2]
        test = (root / ".github/workflows/llama-runtime.yml").read_text()
        prod = (root / ".github/workflows/sign-runtime-prod.yml").read_text()
        caller = (root / ".github/workflows/llama-runtime-promote.yml").read_text()
        self.assertIn("uses: hyperme-sh/host/.github/workflows/sign-runtime-prod.yml@179969a51760ba5ff2848eedd94df023e5eb3405", caller)
        self.assertIn("Record TEST channel checkpoint", test)
        self.assertNotIn("Record PROD channel checkpoint", test)
        self.assertIn("Record PROD channel checkpoint", prod)
        self.assertNotIn("    branches:", prod)
        for workflow in (test, caller):
            self.assertIn("group: llama-runtime-publish", workflow)

    def test_signed_pointer_update_compares_the_snapshot_it_will_replace(self):
        def envelope(asset_id, run_number):
            payload = json.dumps({
                "channel": "test", "source_sha": "a" * 40,
                "asset_id": asset_id, "run_number": run_number,
            })
            return json.dumps({"payload": base64.b64encode(payload.encode()).decode(), "signature": "c2ln"})

        layout = Path(__file__).with_name("layout.sh").resolve()
        runner = '''
set -euo pipefail
source "$1"
gh() { cat; }
check_runtime_pointer test "$2"
'''
        with tempfile.TemporaryDirectory() as directory:
            pointer = Path(directory) / "pointer.json"
            pointer.write_text(envelope(20, 3))
            for asset_id, run_number, expected in [(19, 2, True), (20, 2, True), (21, 2, False), (20, 4, False)]:
                with self.subTest(asset_id=asset_id, run_number=run_number):
                    snapshot = json.dumps({
                        "sha": "previous-blob",
                        "content": base64.b64encode(envelope(asset_id, run_number).encode()).decode(),
                    })
                    result = subprocess.run(
                        ["bash", "-c", runner, "test", str(layout), str(pointer)],
                        input=snapshot, text=True, capture_output=True, check=False,
                    )
                    self.assertEqual(result.returncode == 0, expected, result.stderr)
                    self.assertEqual(result.stdout.strip(), "previous-blob" if expected else "")


class UpstreamVerifyAbort(unittest.TestCase):
    def test_upstream_nonzero_exit_aborts(self):
        with self.assertRaises(SystemExit) as ctx:
            upstream_verify.require_upstream_verify_success(1, "")
        self.assertEqual(ctx.exception.code, 1)

    def test_upstream_exit_code_propagates(self):
        with self.assertRaises(SystemExit) as ctx:
            upstream_verify.require_upstream_verify_success(2, "")
        self.assertEqual(ctx.exception.code, 2)

    def test_upstream_empty_preamble_aborts(self):
        with self.assertRaises(SystemExit):
            upstream_verify.parse_preamble_env("llama_cpp_ref=v0.5.0\n")


class ImmutableGuardAbort(unittest.TestCase):
    def test_immutable_skip_check_aborts_on_digest_mismatch(self):
        body = "version: v0.1.0\ndigest: sha256:old\n"
        with self.assertRaises(SystemExit):
            find_test_record.immutable_skip_check(
                release_exists=True,
                release_body=body,
                immutable_registry_digest="sha256:old",
                build_digest="sha256:new",
            )

    def test_immutable_skip_check_requires_build_digest(self):
        with mock.patch.dict(os.environ, {"IMMUTABLE_DIGEST": "sha256:x"}, clear=True):
            with self.assertRaises(SystemExit):
                find_test_record.main(
                    ["find_test_record.py", "immutable-skip-check"]
                )

    def test_immutable_skip_check_prints_skip_when_matching(self):
        body = "version: v0.1.0\ndigest: sha256:same\n"
        self.assertTrue(
            find_test_record.immutable_skip_check(
                release_exists=True,
                release_body=body,
                immutable_registry_digest="sha256:same",
                build_digest="sha256:same",
            )
        )


class PublishRerun(unittest.TestCase):
    def test_classify_complete_when_record_and_immutable_agree(self):
        body = "version: v0.1.0\nsource_sha: a\ndigest: sha256:abc\n"
        self.assertEqual(
            find_test_record.classify_publish_rerun(
                release_exists=True,
                release_body=body,
                immutable_registry_digest="sha256:abc",
            ),
            "complete",
        )

    def test_classify_conflict_on_digest_mismatch(self):
        body = "version: v0.1.0\nsource_sha: a\ndigest: sha256:old\n"
        self.assertEqual(
            find_test_record.classify_publish_rerun(
                release_exists=True,
                release_body=body,
                immutable_registry_digest="sha256:new",
            ),
            "conflict",
        )

    def test_immutable_tag_must_not_change_when_matching(self):
        body = "version: v0.1.0\ndigest: sha256:same\n"
        self.assertTrue(
            find_test_record.immutable_tag_must_not_change(
                release_exists=True,
                release_body=body,
                immutable_registry_digest="sha256:same",
                build_digest="sha256:same",
            )
        )

    def test_immutable_tag_refuses_new_digest(self):
        body = "version: v0.1.0\ndigest: sha256:old\n"
        with self.assertRaises(SystemExit):
            find_test_record.immutable_tag_must_not_change(
                release_exists=True,
                release_body=body,
                immutable_registry_digest="sha256:old",
                build_digest="sha256:new",
            )


class ProductionRelease(unittest.TestCase):
    def test_production_release_targets_source_sha(self):
        sha = "b" * 40
        argv = find_test_record.production_release_create_argv("v0.1.2", sha)
        self.assertEqual(argv, ["gh", "release", "create", "v0.1.2", "--target", sha])


class FindTestRecord(unittest.TestCase):
    @mock.patch.object(find_test_record, "list_release_tag_names")
    @mock.patch.object(find_test_record, "release_body")
    def test_find_single_match(self, release_body: mock.MagicMock, list_tags: mock.MagicMock):
        list_tags.return_value = ["test-abc", "v0.1.0"]
        release_body.return_value = "version: v0.1.0\nsource_sha: x\n"
        tag = find_test_record.find_test_record("v0.1.0")
        self.assertEqual(tag, "test-abc")

    @mock.patch.object(find_test_record, "list_release_tag_names")
    @mock.patch.object(find_test_record, "release_body")
    def test_version_prefix_not_confused(self, release_body: mock.MagicMock, list_tags: mock.MagicMock):
        list_tags.return_value = ["test-ten"]
        release_body.return_value = "version: v0.1.10\nsource_sha: x\n"
        with self.assertRaises(SystemExit):
            find_test_record.find_test_record("v0.1.1")

    @mock.patch.object(find_test_record, "list_release_tag_names")
    @mock.patch.object(find_test_record, "release_body")
    def test_ambiguous_requires_source_sha(self, release_body: mock.MagicMock, list_tags: mock.MagicMock):
        list_tags.return_value = ["test-aaa", "test-bbb"]
        release_body.side_effect = lambda _tag: "version: v0.1.0\nsource_sha: x\n"
        with self.assertRaises(SystemExit) as ctx:
            find_test_record.find_test_record("v0.1.0")
        self.assertEqual(ctx.exception.code, 2)

    @mock.patch.object(find_test_record, "list_release_tag_names")
    @mock.patch.object(find_test_record, "release_body")
    def test_filter_by_source_sha_uses_view_not_list(
        self, release_body: mock.MagicMock, list_tags: mock.MagicMock
    ):
        sha = "b" * 40
        release_body.return_value = "version: v0.1.0\nsource_sha: x\n"
        tag = find_test_record.find_test_record("v0.1.0", sha)
        self.assertEqual(tag, f"test-{sha}")
        list_tags.assert_not_called()
        release_body.assert_called_once_with(f"test-{sha}")

    @mock.patch.object(find_test_record, "list_release_tag_names")
    def test_paginated_list_finds_old_record(self, list_tags: mock.MagicMock):
        old_sha = "a" * 40
        list_tags.return_value = [f"test-{old_sha}"] + [f"test-{i:040x}" for i in range(150)]
        with mock.patch.object(find_test_record, "release_body") as release_body:
            release_body.side_effect = (
                lambda tag: "version: v0.1.0\n"
                if tag == f"test-{old_sha}"
                else "version: v9.9.9\n"
            )
            tag = find_test_record.find_test_record("v0.1.0")
        self.assertEqual(tag, f"test-{old_sha}")


if __name__ == "__main__":
    unittest.main()
