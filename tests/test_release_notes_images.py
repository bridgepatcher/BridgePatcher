"""Unit tests for images in the release notes shown by the updater."""

import importlib
import unittest

import test_autopatch_followup as platform_stubs

IMAGE_ID   = "1c488458-3379-4635-9d65-0019604c0c88"
OTHER_ID   = "b5e8a0c1-07d8-409f-89f4-b2e616350524"
ATTACHMENT = "https://github.com/user-attachments/assets/"
SIGNED     = f"https://private-user-images.githubusercontent.com/1/2-{IMAGE_ID}.png?jwt=eyJ0.a_b-c_d.e"


def _release(body: str | None, src: str = SIGNED) -> dict:
    return {"body": body, "body_html": f'<p><img alt="image" src="{src}" style="max-width: 100%"></p>'}


def setUpModule():
    global updates
    platform_stubs.setUpModule()
    updates = importlib.import_module("bridgepatcher.support.updates")


def tearDownModule():
    platform_stubs.tearDownModule()


class TestReleaseNotesImages(unittest.TestCase):

    def test_signed_link_is_used(self):
        for body in (f'<img width="1" alt="image" src="{ATTACHMENT}{IMAGE_ID}" />', f"![image]({ATTACHMENT}{IMAGE_ID})"):
            with self.subTest(body=body):
                notes = updates.changelog_from_release_notes(updates.release_notes(_release(body)))
                self.assertEqual(notes, f"![image]({SIGNED})")
                self.assertEqual(updates.changelog_from_release_notes(notes), notes)

    def test_image_without_signed_link_keeps_its_address(self):
        body = f"![image]({ATTACHMENT}{OTHER_ID})"
        self.assertEqual(updates.release_notes(_release(body)), body)
        self.assertEqual(updates.release_notes({"body": body}), body)

    def test_other_hosts_are_not_used(self):
        body = f"![image]({ATTACHMENT}{IMAGE_ID})"
        for src in (f"https://example.com/{IMAGE_ID}.png", f"{SIGNED})[x](https://example.com"):
            with self.subTest(src=src):
                self.assertEqual(updates.release_notes(_release(body, src)), body)

    def test_no_notes(self):
        self.assertEqual(updates.release_notes({"body": None, "body_html": None}), "")


if __name__ == "__main__":
    unittest.main()
