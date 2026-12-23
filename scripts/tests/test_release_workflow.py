"""Run the shell steps that move image tags, with stand-ins for the registry and GitHub."""

from itertools import takewhile
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[2]
COMMIT = "a" * 40
DIGEST = "sha256:" + "1" * 64
OTHER = "sha256:" + "2" * 64

# Each file in $STATE/tags holds the digest that tag names.
DOCKER = """#!/bin/sh
case "$1 $2 $3" in
  "buildx imagetools inspect")
    tag="$STATE/tags/${4##*:}"
    if [ -f "$STATE/registry-down" ]; then echo "connection refused" >&2; exit 1; fi
    if [ -f "$STATE/unreadable/${4##*:}" ]; then
      echo "ERROR: $4: not found" >&2; echo "ERROR: connection refused" >&2; exit 1
    fi
    if [ ! -f "$tag" ]; then echo "ERROR: $4: not found" >&2; exit 1; fi
    cat "$tag" ;;
  "buildx imagetools create")
    echo "$*" >> "$STATE/created"
    printf '%s' "${7##*@}" > "$STATE/tags/${6##*:}" ;;
  "pull --quiet "*) test ! -f "$STATE/pull-fails" ;;
  "image inspect "*) cat "$STATE/tags/latest" ;;
  "login ghcr.io --username"|"logout ghcr.io "|"pull ghcr.io/"*) ;;
  *) echo "unexpected docker command: $*" >&2; exit 1 ;;
esac
"""
GH = """#!/bin/sh
echo "$*" >> "$STATE/verified"
test -f "$STATE/attested"
"""


def step_script(workflow, name):
    text = (ROOT / ".github/workflows" / workflow).read_text()
    step = text.split("      - name: " + name + "\n", 1)[1].split("\n      - ", 1)[0]
    script = step.split("        run: |\n", 1)[1].splitlines(keepends=True)
    # The last step of a job ends where the indentation does.
    return textwrap.dedent("".join(takewhile(lambda line: line.startswith(" " * 10) or not line.strip(), script)))


class WorkflowStepTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name)
        (self.state / "tags").mkdir()
        (self.state / "bin").mkdir()
        (self.state / "unreadable").mkdir()
        for name, source in {"docker": DOCKER, "gh": GH}.items():
            (self.state / "bin" / name).write_text(source)
            (self.state / "bin" / name).chmod(0o755)

    def run_step(self, workflow, name, **environment):
        # The runner uses these options for a step without an explicit shell.
        # An old bash lacks ${VALUE,,}; the repository name here is already lower case.
        script = step_script(workflow, name).replace("${GITHUB_REPOSITORY,,}", "${GITHUB_REPOSITORY}")
        return subprocess.run(
            ["bash", "-e", "-c", script], cwd=self.state, capture_output=True, text=True, check=False,
            env={"PATH": f"{self.state / 'bin'}:{os.environ['PATH']}", "STATE": str(self.state),
                 "GITHUB_REPOSITORY": "chrisbennight/mcp-unifi-rs", "GITHUB_SHA": COMMIT, "GITHUB_REF_NAME": "v1.2.3",
                 "GITHUB_ACTOR": "synthetic", "GHCR_TOKEN": "synthetic", **environment})

    def created(self):
        log = self.state / "created"
        return log.read_text().splitlines() if log.exists() else []

    def release(self, *, attested=True, image=DIGEST, version=None):
        if attested:
            (self.state / "attested").touch()
        for tag, digest in {"sha-" + COMMIT: image, "v1.2.3": version}.items():
            if digest:
                (self.state / "tags" / tag).write_text(digest)
        return self.run_step("release.yml", "Add the version to the published image")

    def test_a_version_names_the_image_main_published(self):
        for version in (None, DIGEST):
            with self.subTest(version=version):
                result = self.release(version=version)
                self.assertEqual(result.returncode, 0, result.stderr)
                image = "ghcr.io/chrisbennight/mcp-unifi-rs"
                self.assertEqual(self.created().pop(),
                                 f"buildx imagetools create --prefer-index=false --tag {image}:v1.2.3 {image}@{DIGEST}")

    def test_a_version_needs_an_image_main_attested(self):
        self.assertNotEqual(self.release(attested=False).returncode, 0)
        self.assertEqual(self.created(), [])
        self.assertIn(f"@{DIGEST} --repo chrisbennight/mcp-unifi-rs --source-ref refs/heads/main "
                      f"--source-digest {COMMIT}", (self.state / "verified").read_text())

    def test_a_version_needs_a_published_image(self):
        self.assertNotEqual(self.release(image=None).returncode, 0)
        self.assertEqual(self.created(), [])

    def test_a_version_is_not_written_when_the_lookup_is_uncertain(self):
        (self.state / "unreadable/v1.2.3").touch()
        self.assertNotEqual(self.release().returncode, 0)
        self.assertEqual(self.created(), [])

    def test_a_version_never_moves_to_another_image(self):
        self.assertNotEqual(self.release(version=OTHER).returncode, 0)
        self.assertEqual(self.created(), [])

    def test_a_run_publishes_only_a_commit_without_a_tag(self):
        output, tag = self.state / "output", "sha-" + COMMIT
        def look():
            return self.run_step("build.yml", "Look for the commit tag", GITHUB_OUTPUT=str(output)).returncode
        self.assertEqual(look(), 0)
        self.assertFalse(output.exists())
        (self.state / "unreadable" / tag).touch()
        self.assertNotEqual(look(), 0)
        self.assertFalse(output.exists())
        (self.state / "unreadable" / tag).unlink()
        (self.state / "tags" / tag).write_text(DIGEST)
        self.assertEqual(look(), 0)
        self.assertEqual(output.read_text(), "published=true\n")

    def test_the_commit_tag_is_assigned_once(self):
        image, tag = "ghcr.io/chrisbennight/mcp-unifi-rs", "sha-" + COMMIT
        def assign():
            return self.run_step("build.yml", "Assign the commit tag", IMAGE=image, IMAGE_DIGEST=DIGEST).returncode
        (self.state / "unreadable" / tag).touch()
        self.assertNotEqual(assign(), 0)
        self.assertEqual(self.created(), [])
        (self.state / "unreadable" / tag).unlink()
        self.assertEqual(assign(), 0)
        self.assertEqual((self.state / "tags" / tag).read_text(), DIGEST)
        self.assertEqual(assign(), 0, "the tag already names this image")
        (self.state / "tags" / tag).write_text(OTHER)
        self.assertNotEqual(assign(), 0, "another run published this commit")
        self.assertEqual((self.state / "tags" / tag).read_text(), OTHER)
        self.assertEqual(len(self.created()), 1)

    def test_the_commit_tag_follows_the_evidence(self):
        text = (ROOT / ".github/workflows/build.yml").read_text()
        publish, tag = text.split("\n  publish:\n", 1)[1].split("\n  tag:\n", 1)
        image = text.split("\n  image:\n", 1)[1].split("    steps:\n", 1)[0]
        self.assertIn("needs.find.outputs.published != 'true'", image)
        condition = publish.split("    if: ", 1)[1].split("\n", 1)[0]
        self.assertTrue(publish.startswith("    needs: image\n"))
        self.assertIn("github.ref == 'refs/heads/main' && needs.image.outputs.publish == 'true'", condition)
        self.assertNotIn("event_name", condition)
        self.assertLess(publish.index("uses: actions/attest@"), publish.index("name: Retain verified publication record"))
        self.assertTrue(tag.startswith("    needs: publish\n"))

    def commit(self, message):
        git = ["git", "-c", "user.name=synthetic", "-c", "user.email=synthetic@example.invalid",
               "-c", "commit.gpgsign=false"]
        subprocess.run([*git, "commit", "--quiet", "--allow-empty", "-m", message], cwd=self.state, check=True)
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.state, check=True,
                              capture_output=True, text=True).stdout.strip()

    def test_one_run_at_a_time_moves_latest(self):
        latest = (ROOT / ".github/workflows/build.yml").read_text().split("\n  latest:\n", 1)[1]
        self.assertIn("    concurrency:\n      group: mcp-unifi-rs-latest\n      queue: max\n"
                      "      cancel-in-progress: false\n", latest)

    def test_latest_only_moves_forward(self):
        subprocess.run(["git", "init", "--quiet"], cwd=self.state, check=True)
        first, second = self.commit("first"), self.commit("second")
        subprocess.run(["git", "checkout", "--quiet", "--orphan", "rewritten"], cwd=self.state, check=True)
        unrelated = self.commit("unrelated")
        for current, commit, moves in ((None, first, True), (first, second, True), (second, first, False),
                                       (unrelated, second, False)):
            with self.subTest(current=current, commit=commit):
                (self.state / "created").unlink(missing_ok=True)
                (self.state / "tags/latest").unlink(missing_ok=True)
                if current:
                    (self.state / "tags/latest").write_text(current)
                result = self.run_step("build.yml", "Move latest forward", GITHUB_SHA=commit, IMAGE_DIGEST=DIGEST)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(len(self.created()), int(moves))
                if moves:
                    self.assertTrue(self.created()[0].endswith("@" + DIGEST))

    def test_latest_stays_when_the_registry_cannot_be_read(self):
        subprocess.run(["git", "init", "--quiet"], cwd=self.state, check=True)
        # Without the failure, latest would move from the first commit to the second.
        (self.state / "tags/latest").write_text(self.commit("first"))
        second = self.commit("second")
        for failure in ("registry-down", "pull-fails"):
            with self.subTest(failure=failure):
                (self.state / failure).touch()
                self.assertNotEqual(self.run_step("build.yml", "Move latest forward", GITHUB_SHA=second).returncode, 0)
                (self.state / failure).unlink()
                self.assertEqual(self.created(), [])

    def test_a_release_tag_is_a_version(self):
        for tag, valid in {"v1.2.3": True, "v1.2.3-rc.1": True, "v1.2": False, "v1.2.3-": False, "vnext": False}.items():
            with self.subTest(tag=tag):
                result = self.run_step("release.yml", "Validate release tag", GITHUB_REF_NAME=tag)
                self.assertEqual(result.returncode == 0, valid)


if __name__ == "__main__":
    unittest.main()
