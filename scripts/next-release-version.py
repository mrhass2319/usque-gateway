import json
import os
import re
import subprocess
from pathlib import Path

SEMVER = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)")


def command(*arguments):
    return subprocess.check_output(arguments, text=True).strip()


def version_tuple(version):
    match = SEMVER.fullmatch(version)
    if not match:
        raise SystemExit(f"Invalid semantic version: {version!r}")
    return tuple(int(part) for part in match.groups())


def read_version_file():
    path = Path("VERSION")
    if path.is_symlink() or not path.is_file():
        raise SystemExit("VERSION must be a regular file in the repository root")
    contents = path.read_bytes()
    if len(contents) > 32 or b"\0" in contents:
        raise SystemExit("VERSION must be a short single-line semantic version")
    try:
        version = contents.decode("ascii").strip()
    except UnicodeDecodeError as error:
        raise SystemExit("VERSION must contain only ASCII characters") from error
    raw = contents.decode("ascii")
    version = raw.strip()
    if raw not in {version, version + "\n"}:
        raise SystemExit("VERSION must contain exactly one semantic version and no extra whitespace")
    version_tuple(version)
    return version


def main():
    version = read_version_file()
    repository = os.environ["GH_REPO"]
    releases = json.loads(
        command(
            "gh", "release", "list", "--repo", repository,
            "--limit", "1000", "--json", "tagName",
        )
    )
    command("git", "fetch", "--tags", "origin")
    latest = releases[0]["tagName"] if releases else ""
    latest_version = latest.removeprefix("v") if latest else ""
    if latest:
        version_tuple(latest_version)

    current = version_tuple(version)
    if latest and current < version_tuple(latest_version):
        raise SystemExit(
            f"VERSION {version} is older than the latest release {latest}"
        )
    release_candidate = not latest or current > version_tuple(latest_version)
    version_changed = not latest or bool(
        command("git", "diff", "--name-only", f"{latest}..HEAD", "--", "VERSION")
    )
    force = os.environ.get("FORCE_RELEASE", "false").lower() == "true"
    release_required = release_candidate and (version_changed or force)
    commit_count = int(command("git", "rev-list", "--count", f"{latest}..HEAD" if latest else "HEAD"))

    verified = False
    if release_required:
        commit_sha = command("git", "rev-parse", "HEAD")
        commit = json.loads(command("gh", "api", f"repos/{repository}/commits/{commit_sha}"))
        verification = commit.get("commit", {}).get("verification", {})
        verified = verification.get("verified") is True
        if not verified:
            raise SystemExit(
                f"Release commit {commit_sha} is not verified: {verification.get('reason', 'unknown')}"
            )

    outputs = {
        "release": "true" if release_required else "false",
        "tag": f"v{version}",
        "previous_tag": latest,
        "commit_count": str(commit_count),
        "version_changed": "true" if version_changed else "false",
        "verified": "true" if verified else "false",
    }
    print("Release plan: " + ", ".join(f"{name}={value}" for name, value in outputs.items()))
    output_path = os.environ.get("GITHUB_OUTPUT")
    if output_path:
        with open(output_path, "a") as output:
            for name, value in outputs.items():
                output.write(f"{name}={value}\n")


if __name__ == "__main__":
    main()
