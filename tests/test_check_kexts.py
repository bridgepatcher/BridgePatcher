import contextlib
import importlib.util
import io
import json
import plistlib
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
CHECK_KEXTS_FILE = REPO_ROOT / ".github" / "scripts" / "check_kexts.py"
REVIEWED_WARNINGS_FILE = REPO_ROOT / ".github" / "kext-warnings-reviewed.txt"
KEXT_CHECK_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "kext-check.yml"


def _load_check_kexts():
    spec = importlib.util.spec_from_file_location("_bp_test_check_kexts", CHECK_KEXTS_FILE)
    module = importlib.util.module_from_spec(spec)
    sys.modules["_bp_test_check_kexts"] = module
    spec.loader.exec_module(module)
    return module


class TestReviewedWarningsParser(unittest.TestCase):
    def setUp(self) -> None:
        self.ck = _load_check_kexts()

    def test_parses_valid_entries_and_rejects_errors_malformed_and_symlinks(self) -> None:
        h1 = "A" * 64
        h2 = "b" * 64
        h3 = "c" * 64
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "reviewed.txt"
            p.write_text(
                "\n".join([
                    "# comment line",
                    "",
                    f"no-stack-protector {h1}  # Innie reason",
                    f"unsafe-string {h2}  # string reason",
                    f"user-client {h1} {h3}  # AppleALC reason",
                    # Rejected: error rules can never be accepted
                    f"wx-memory {h1}  # must be ignored",
                    f"dependency {h1}  # must be ignored",
                    f"patched-check {h1}  # must be ignored",
                    # Rejected: wrong hash count or bad hex
                    f"user-client {h1}  # missing info sha256",
                    f"no-stack-protector {h1} {h2}  # too many hashes",
                    f"no-stack-protector {'z' * 64}  # non-hex",
                    "no-stack-protector short  # too short",
                ]) + "\n",
                encoding="utf-8",
            )
            parsed = self.ck.reviewed_warnings(p)
            self.assertEqual(
                parsed,
                {
                    ("no-stack-protector", h1.lower()): "Innie reason",
                    ("unsafe-string", h2.lower()): "string reason",
                    ("user-client", h1.lower(), h3.lower()): "AppleALC reason",
                },
            )

            link = Path(tmp) / "link.txt"
            link.symlink_to(p)
            self.assertEqual(self.ck.reviewed_warnings(link), {})

            fake_kext = self.ck.Kext("payloads/Kexts/Misc/Fake.zip", "Fake.kext", {}, b"fake", "Fake", [])
            fake_kext.info_sha256 = h2.lower()
            self.assertIsNone(self.ck._warning_review_key(fake_kext, "wx-memory"))
            self.assertIsNone(self.ck._warning_review_key(fake_kext, "dependency"))


class TestReviewedWarningsIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.ck = _load_check_kexts()

    def _build_mini_repo(self, dest: Path, include_zips: list) -> None:
        (dest / "licenses").mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO_ROOT / "licenses" / "kexts.json", dest / "licenses" / "kexts.json")
        (dest / "payloads" / "Config").mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO_ROOT / "payloads" / "Config" / "config.plist", dest / "payloads" / "Config" / "config.plist")
        for rel in include_zips:
            dst = dest / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / rel, dst)

    def test_repo_tree_clears_reviewed_warnings_and_flags_when_unreviewed(self) -> None:
        reviewed_map = self.ck.reviewed_warnings(REVIEWED_WARNINGS_FILE)
        self.assertEqual(len(reviewed_map), 6)

        res_reviewed = self.ck.run_tree(REPO_ROOT, reviewed_warn=reviewed_map)
        self.assertIsNone(res_reviewed["fatal"])
        self.assertEqual(res_reviewed["findings"], [])
        self.assertEqual(
            {(r["rule"], r["bundle_id"]) for r in res_reviewed["reviewed"]},
            {
                ("no-stack-protector", "com.cdf.Innie"),
                ("user-client", "as.vit9696.AppleALC"),
                ("user-client", "as.vit9696.AppleALCU"),
            },
        )
        rendered = self.ck.render(res_reviewed, "tree")
        self.assertIn("0 error(s), 0 warning(s) (3 reviewed)", rendered)

        res_unreviewed = self.ck.run_tree(REPO_ROOT, reviewed_warn={})
        self.assertEqual(len(res_unreviewed["findings"]), 3)
        self.assertEqual(res_unreviewed["reviewed"], [])

    def test_partial_review_still_flags_unreviewed_variant_archive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._build_mini_repo(
                root,
                [
                    "payloads/Kexts/Misc/Innie-v1.3.1-RELEASE.zip",
                    "payloads/Kexts/Misc/Innie-v1.3.1-DEBUG.zip",
                ],
            )
            full_map = self.ck.reviewed_warnings(REVIEWED_WARNINGS_FILE)
            # Keep only RELEASE's hash; DEBUG must still surface as a warning
            release_only = {k: v for k, v in full_map.items() if "RELEASE" in v and k[0] == "no-stack-protector"}
            self.assertEqual(len(release_only), 1)

            res = self.ck.run_tree(root, reviewed_warn=release_only)
            self.assertEqual(len(res["findings"]), 1)
            self.assertEqual(res["findings"][0]["rule"], "no-stack-protector")
            self.assertEqual(res["findings"][0]["archives"], ["payloads/Kexts/Misc/Innie-v1.3.1-DEBUG.zip"])
            self.assertEqual(len(res["reviewed"]), 1)
            self.assertEqual(res["reviewed"][0]["archives"], ["payloads/Kexts/Misc/Innie-v1.3.1-RELEASE.zip"])

    def test_info_plist_change_invalidates_user_client_review_and_pr_cannot_self_approve(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "base"
            pr = Path(tmp) / "pr"
            lilu_rel = next((REPO_ROOT / "payloads/Kexts/Acidanthera").glob("Lilu-v*-RELEASE.zip")).relative_to(REPO_ROOT).as_posix()
            zips = [
                lilu_rel,
                "payloads/Kexts/Acidanthera/AppleALC-v1.9.5-RELEASE.zip",
            ]
            self._build_mini_repo(base, zips)
            self._build_mini_repo(pr, zips)
            (base / ".github").mkdir(parents=True, exist_ok=True)
            shutil.copy2(REVIEWED_WARNINGS_FILE, base / ".github" / "kext-warnings-reviewed.txt")

            # Modify AppleALC.kext/Contents/Info.plist inside PR zip while keeping executable identical
            pr_zip = pr / "payloads/Kexts/Acidanthera/AppleALC-v1.9.5-RELEASE.zip"
            rebuilt_zip = pr / "rebuilt.zip"
            new_info_sha = ""
            with zipfile.ZipFile(pr_zip, "r") as zin, zipfile.ZipFile(rebuilt_zip, "w", compression=zipfile.ZIP_DEFLATED) as zout:
                for info in zin.infolist():
                    data = zin.read(info.filename)
                    if info.filename == "AppleALC.kext/Contents/Info.plist":
                        plist = plistlib.loads(data)
                        plist["BridgePatcherTestMarker"] = True
                        data = plistlib.dumps(plist)
                        new_info_sha = self.ck.hashlib.sha256(data).hexdigest()
                    zout.writestr(info, data)
            rebuilt_zip.replace(pr_zip)

            # PR tries to self-approve the modified Info.plist in its own .github/kext-warnings-reviewed.txt
            (pr / ".github").mkdir(parents=True, exist_ok=True)
            (pr / ".github" / "kext-warnings-reviewed.txt").write_text(
                f"user-client 7719cec9f578cb14f7b4543b8e0ddb6e75330be8f178e326aecf17a723898378 {new_info_sha} # self-approved\n",
                encoding="utf-8",
            )

            out_json = Path(tmp) / "result.json"
            old_argv = sys.argv
            try:
                sys.argv = [
                    "check_kexts.py",
                    "--root", str(pr),
                    "--baseline", str(base),
                    "--json", str(out_json),
                ]
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = self.ck.main()
            finally:
                sys.argv = old_argv

            self.assertEqual(rc, 0)  # warning, not error
            result = json.loads(out_json.read_text(encoding="utf-8"))
            new_warnings = [f for f in result["findings"] if f.get("new")]
            self.assertEqual(len(new_warnings), 1)
            self.assertEqual(new_warnings[0]["rule"], "user-client")
            self.assertEqual(new_warnings[0]["bundle_id"], "as.vit9696.AppleALC")


class TestKextCheckWorkflowConfig(unittest.TestCase):
    def test_workflow_fetches_reviewed_warnings_from_base_and_gates_release_comments(self) -> None:
        text = KEXT_CHECK_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(".github/kext-warnings-reviewed.txt", text)
        self.assertIn("--reviewed-warnings", text)
        self.assertIn("isRelease && (errors > 0 || fatal)", text)


if __name__ == "__main__":
    unittest.main()
