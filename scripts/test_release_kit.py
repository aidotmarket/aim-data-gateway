"""Exercise the release kit CLIs without a registry, Docker daemon or signing service."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
TAG = "v1.2.3"
DIGEST = "sha256:" + "1" * 64
GATEWAY = "ghcr.io/aidotmarket/aim-gateway@" + DIGEST
MANIFEST = "kit-manifest.json"
BUNDLE = "kit-manifest.sigstore.json"
ARCHIVE = "aim-gateway-kit.tar.gz"


class ReleaseKitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=os.environ.get("KD_BRIDGE_JOB_SCRATCH"))
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.output = self.work / "assets"
        self.root = self.output / "kit"
        self.sbom = self.work / "sbom.json"
        self.sbom.write_text('{"spdxVersion":"SPDX-2.3"}')
        self.manifest = self.output / MANIFEST
        self.bundle = self.output / BUNDLE
        self.archive = self.output / ARCHIVE
        self.env = dict(os.environ, KIT_PROFILES="own-https own-https-acme cloudflare-named", KIT_TEST_RELEASE_TAG=TAG,
                        PATH=str(self.work) + os.pathsep + os.environ["PATH"])
        self.env["KIT_COMPATIBILITY"] = json.dumps({platform: "test fixture" for platform in
                                                   ("linux_server", "linux_cloud", "windows_wsl2")})
        for role in ("SQUID", "TLS_PROXY", "PROBE", "CLOUDFLARED"):
            self.env[role + "_IMAGE"] = "example.invalid/" + role.lower() + "@sha256:" + "2" * 64
        for key in ("GATEWAY_IMAGE", "AIM_GATEWAY_IMAGE_DIGEST"):
            self.env.pop(key, None)
        self.stub("cosign", """
import hashlib, os, sys
from pathlib import Path
args = sys.argv[1:]
identity = "https://github.com/aidotmarket/aim-data-gateway/.github/workflows/release.yml@refs/tags/" + os.environ["KIT_TEST_RELEASE_TAG"]
assert args[:2] == ["verify-blob", "--offline"]
assert args[args.index("--certificate-identity") + 1] == identity
assert args[args.index("--certificate-oidc-issuer") + 1] == "https://token.actions.githubusercontent.com"
assert hashlib.sha256(Path(args[-1]).read_bytes()).hexdigest() == Path(args[args.index("--bundle") + 1]).read_text()
""")
        self.stub("docker", f"""
import sys
from pathlib import Path
Path({str(self.work / 'docker-called')!r}).touch()
assert sys.argv[1:5] == ["volume", "inspect", "--format", "{{{{.Name}}}}"]
print(sys.argv[-1])
""")

    def stub(self, name, source):
        executable = self.work / name
        executable.write_text("#!/usr/bin/env python3\n" + source)
        executable.chmod(0o700)

    def script(self, name, *args, root=ROOT):
        return subprocess.run([sys.executable, str(root / "scripts" / name), *map(str, args)],
                              cwd=self.work, env=self.env, capture_output=True, text=True)

    def generate(self, digest=DIGEST, *, tag=TAG):
        return self.script("generate-kit-manifest.py", "--tag", tag, "--digest", digest,
                           "--sbom", self.sbom, "--output-dir", self.output)

    def sign_fixture(self):
        self.bundle.write_text(hashlib.sha256(self.manifest.read_bytes()).hexdigest())

    def package(self, tag=TAG):
        result = self.generate(tag=tag)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.env["KIT_TEST_RELEASE_TAG"] = tag
        self.sign_fixture()

    def remove_packaged_sbom(self):
        self.package()
        shutil.copyfile(self.bundle, self.output / "kit-manifest.json.bundle")
        (self.root / "aim-gateway.spdx.json").unlink()

    def sign_leading_zero_prerelease(self):
        tag = "v1.2.3-01"
        manifest = json.loads(self.manifest.read_text())
        manifest["kit_version"] = manifest["gateway_version"] = tag[1:]
        manifest["links"]["sbom"] = manifest["links"]["sbom"].replace(self.env["KIT_TEST_RELEASE_TAG"], tag)
        self.manifest.write_text(json.dumps(manifest))
        self.env["KIT_TEST_RELEASE_TAG"] = tag
        self.sign_fixture()

    def shell_preflight(self, platform):
        command = ["sh", str(self.root / "install-kit/preflight.sh"), "--report", "--platform", platform]
        return subprocess.run(command, cwd=self.work, env=self.env, capture_output=True, text=True)

    def powershell_preflight(self):
        command = ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(self.root / "install-kit/preflight.ps1"),
                   "-Report"]
        return subprocess.run(command, cwd=self.work, env=self.env, capture_output=True, text=True)

    def release_options(self):
        return ("--release-tag", TAG, "--manifest", self.manifest, "--bundle", self.bundle)

    def verify(self):
        return self.script("verify-kit-manifest.py", *self.release_options(), "--archive", self.archive, root=self.root)

    def render(self, *options):
        return self.script("render-release-compose.py", "--kit", *self.release_options(),
                           "--state-volume", "retained_state", "--source-folder", self.work,
                           "--gateway-config", self.sbom, "--door-hostname", "data.example.org",
                           "--certificate", self.sbom, "--private-key", self.sbom, *options, root=self.root)

    def test_exact_archive_verifies_and_detects_tampering(self):
        self.package()
        manifest = json.loads(self.manifest.read_text())
        self.assertEqual(manifest["images"]["gateway"], GATEWAY)
        with tarfile.open(self.archive) as archive:
            self.assertEqual(set(archive.getnames()), set(manifest["files"]))
            self.assertIn("SECURITY.md", archive.getnames())
            self.assertTrue(all(entry.isfile() for entry in archive))
        verified = self.verify()
        self.assertEqual(verified.returncode, 0, verified.stderr)
        for path in (self.archive, self.manifest, self.root / "install-kit/install.sh"):
            with self.subTest(path=path.name):
                original = path.read_bytes()
                path.write_bytes(original + b"\n")
                self.assertEqual(self.verify().returncode, 1)
                path.write_bytes(original)

    def assert_packaged_report(self, result, platform):
        self.assertIn(result.returncode, (1, 2), result.stderr)
        self.assertTrue(result.stdout, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(set(report), {"schema_version", "kit_version", "platform", "generated_at", "checks"})
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["kit_version"], json.loads(self.manifest.read_text())["kit_version"])
        self.assertEqual(report["platform"], platform)
        self.assertEqual(len(report["checks"]), 23)
        for check in report["checks"]:
            self.assertEqual(set(check), {"code", "outcome", "checked_at"})
            self.assertRegex(check["checked_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_packaged_linux_and_wsl_reports_use_signed_version(self):
        self.package()
        for platform in ("linux_server", "windows_wsl2"):
            with self.subTest(platform=platform):
                result = self.script("check-install-kit.py", "--preflight", "--report", "--platform", platform,
                                     root=self.root)
                self.assert_packaged_report(result, platform)
        self.bundle.write_text("invalid-signature")
        result = self.script("check-install-kit.py", "--preflight", "--report", root=self.root)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("release signature could not be verified", result.stderr)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell unavailable")
    def test_packaged_windows_report_uses_signed_version(self):
        self.package()
        self.assert_packaged_report(self.powershell_preflight(), "windows_wsl2")
        # A readable manifest with an invalid signature must produce no report.
        self.bundle.write_text("invalid-signature")
        result = self.powershell_preflight()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("signed kit version could not be verified", result.stderr)

    def test_packaged_linux_and_wsl_preflight_reject_missing_sbom(self):
        self.remove_packaged_sbom()
        for platform in ("linux_server", "windows_wsl2"):
            with self.subTest(platform=platform):
                result = self.shell_preflight(platform)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertIn("Part of the kit is missing or linked", result.stderr)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell unavailable")
    def test_packaged_windows_preflight_rejects_missing_sbom(self):
        self.remove_packaged_sbom()
        result = self.powershell_preflight()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("signed kit version could not be verified", result.stderr)

    def test_generation_validates_prerelease_identifiers(self):
        result = self.generate(tag="v1.2.3-01")
        self.assertEqual(result.returncode, 1)
        self.assertIn("release tag or gateway digest is invalid", result.stderr)
        self.assertFalse(self.output.exists())
        self.package(tag="v1.2.3-rc.1")
        self.assertEqual(json.loads(self.manifest.read_text())["kit_version"], "1.2.3-rc.1")

    def test_python_preflight_validates_prerelease_identifiers(self):
        self.package(tag="v1.2.3-rc.1")
        self.assert_packaged_report(self.shell_preflight("linux_server"), "linux_server")
        self.sign_leading_zero_prerelease()
        result = self.shell_preflight("linux_server")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("Signed release information is missing", result.stderr)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell unavailable")
    def test_powershell_preflight_validates_prerelease_identifiers(self):
        self.package(tag="v1.2.3-rc.1")
        self.assert_packaged_report(self.powershell_preflight(), "windows_wsl2")
        self.sign_leading_zero_prerelease()
        result = self.powershell_preflight()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("signed kit version could not be verified", result.stderr)

    def test_generation_requires_helper_and_gateway_pins(self):
        self.assertEqual(self.generate("latest").returncode, 1)
        self.env.pop("CLOUDFLARED_IMAGE")
        failed = self.generate()
        self.assertEqual(failed.returncode, 1)
        self.assertIn("image is missing or unpinned", failed.stderr)
        self.assertFalse(self.manifest.exists())

    def test_missing_signed_pin_fails_before_docker(self):
        self.package()
        manifest = json.loads(self.manifest.read_text())
        manifest["images"].pop("tls_proxy")
        self.manifest.write_text(json.dumps(manifest))
        self.sign_fixture()
        self.assertEqual(self.render().returncode, 1)
        missing_bundle = self.bundle
        missing_bundle.unlink()
        self.assertEqual(self.render().returncode, 1)
        self.assertFalse((self.work / "docker-called").exists())

    def test_standalone_render_pins_both_image_and_verifier_digest(self):
        output = self.work / "compose.yaml"
        rendered = self.script("render-release-compose.py", DIGEST, output)
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        source = output.read_text()
        self.assertIn("image: " + GATEWAY, source)
        self.assertIn("AIM_GATEWAY_IMAGE_DIGEST: " + DIGEST, source)
        self.assertNotIn("    build:", source)
        self.assertNotIn("AIM_PAIRING_CODE", source)

    def test_default_reverse_proxy_and_named_tunnel_render_verified_pins(self):
        self.package()
        default = self.render()
        self.assertEqual(default.returncode, 0, default.stderr)
        services = json.loads(default.stdout)["services"]
        gateway = services["aim-gateway"]
        self.assertEqual(gateway["image"], GATEWAY)
        self.assertEqual(gateway["environment"], {"AIM_GATEWAY_IMAGE_DIGEST": DIGEST})
        self.assertEqual(gateway["depends_on"], ["connect-proxy"])
        self.assertEqual(gateway["pull_policy"], "never")
        self.assertEqual(set(gateway["networks"]), {"gateway"})
        self.assertEqual(services["https-door"]["image"], self.env["TLS_PROXY_IMAGE"])
        self.assertEqual(services["https-door"]["ports"], ["443:8443"])
        self.assertNotIn("named-tunnel", services)
        acme = self.render("--certificate-mode", "acme", "--acme-state-volume", "certificate-state")
        self.assertEqual(acme.returncode, 0, acme.stderr)
        self.assertIn("acme-proxy", json.loads(acme.stdout)["services"])
        self.assertEqual(self.render("--provider-in-front").returncode, 1)
        self.assertEqual(self.render("--provider-in-front", "--certificate-mode", "acme").returncode, 1)

        config, credential = self.work / "tunnel.yaml", self.work / "credentials.json"
        tunnel_id = "01234567-89ab-cdef-0123-456789abcdef"
        template = (self.root / "install-kit/cloudflare-named/config.yaml").read_text()
        config.write_text(template.replace("00000000-0000-0000-0000-000000000000", tunnel_id)
                          .replace("downloads.example.invalid", "data.example.org"))
        credential.write_text("fixture secret marker")
        credential.chmod(0o600)
        options = ("--door-profile", "cloudflare-named", "--tunnel-id", tunnel_id,
                   "--tunnel-config", config, "--tunnel-credential-file", credential)
        traffic, plan = "--acknowledge-provider-traffic", "--acknowledge-provider-plan"
        for acknowledgement in (traffic, plan):
            self.assertEqual(self.render(*options, acknowledgement).returncode, 1)
        named = self.render(*options, traffic, plan)
        self.assertEqual(named.returncode, 0, named.stderr)
        services = json.loads(named.stdout)["services"]
        self.assertNotIn("https-door", services)
        self.assertNotIn("fixture secret marker", named.stdout)
        tunnel = services["named-tunnel"]
        self.assertEqual(tunnel["image"], self.env["CLOUDFLARED_IMAGE"])
        self.assertIn("--no-autoupdate", tunnel["command"])
        self.assertEqual(tunnel["restart"], "unless-stopped")
        self.assertEqual(set(tunnel["networks"]), {"gateway", "tunnel-outbound"})

        manifest = json.loads(self.manifest.read_text())
        manifest["profiles"] = ["own-https"]
        self.manifest.write_text(json.dumps(manifest))
        self.sign_fixture()
        self.assertIn("unavailable in this signed kit", self.render(*options, traffic, plan).stderr)

    def test_workflow_stages_signed_bytes_and_gates_public_promotion(self):
        source = (ROOT / ".github/workflows/release.yml").read_text()
        stage, promote = source.split("  promote-kit:\n")
        self.assertIn("vars.S1964_KIT_CANDIDATE_TAG == github.ref_name", stage)
        self.assertLess(stage.index("scripts/generate-kit-manifest.py"), stage.index("cosign sign-blob"))
        self.assertLess(stage.index("cosign sign-blob"), stage.index("scripts/verify-kit-manifest.py"))
        self.assertLess(stage.index("scripts/verify-kit-manifest.py"), stage.index("name: s1964-kit-candidate"))
        self.assertNotIn("gh release upload", stage)
        self.assertIn("github.event_name == 'workflow_dispatch'", promote)
        self.assertIn("S1964_KIT_APPROVED_MANIFEST_SHA256", promote)
        self.assertIn("run-id: ${{ inputs.kit_run_id }}", promote)
        self.assertLess(promote.index("cosign verify-blob"), promote.index("tar -xzf"))
        self.assertLess(promote.index("scripts/verify-kit-manifest.py"), promote.index("gh release upload"))
        self.assertNotIn("sign-blob", promote)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell unavailable")
    def test_powershell_installer_forwards_options_to_selected_wsl_distribution(self):
        wrapper = ROOT / "install-kit/install.ps1"
        script = """
function wsl.exe {
    ConvertTo-Json -Compress -InputObject $args
    $global:LASTEXITCODE = 19
}
& $env:KIT_TEST_WRAPPER -ServingDistro 'Serving Linux' -Action pair '--source-folder' '/local/export table'
exit $LASTEXITCODE
"""
        result = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", script],
                                env=dict(self.env, KIT_TEST_WRAPPER=str(wrapper)), capture_output=True, text=True)
        self.assertEqual(result.returncode, 19, result.stderr)
        self.assertEqual(json.loads(result.stdout), ["--distribution", "Serving Linux", "--cd", str(ROOT),
                                                     "--exec", "sh", "install-kit/install.sh", "pair",
                                                     "--source-folder", "/local/export table"])


if __name__ == "__main__":
    unittest.main()
