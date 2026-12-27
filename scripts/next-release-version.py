import datetime
import json
import os
import re
import subprocess


def command(*arguments):
    return subprocess.check_output(arguments, text=True).strip()


def main():
    repository = os.environ["GH_REPO"]
    releases = json.loads(
        command(
            "gh", "release", "list", "--repo", repository,
            "--limit", "1000", "--json", "tagName",
        )
    )
    command("git", "fetch", "--tags", "origin")
    latest = releases[0]["tagName"] if releases else ""
    revision_range = f"{latest}..HEAD" if latest else "HEAD"
    commits = int(command("git", "rev-list", "--count", revision_range))

    now = datetime.datetime.now(datetime.timezone.utc)
    prefix = f"v{now.year}.{now.month}"
    versions = []
    pattern = re.compile(rf"^{re.escape(prefix)}\.(\d+)$")
    for release in releases:
        match = pattern.match(release.get("tagName", ""))
        if match:
            versions.append(int(match.group(1)))
    version = f"{prefix}.{max(versions, default=0) + 1}"

    outputs = {
        "release": "true" if commits > 0 else "false",
        "tag": version,
        "previous_tag": latest,
        "commit_count": str(commits),
    }
    output_path = os.environ.get("GITHUB_OUTPUT")
    if output_path:
        with open(output_path, "a") as output:
            for name, value in outputs.items():
                output.write(f"{name}={value}\n")
    else:
        for name, value in outputs.items():
            print(f"{name}={value}")


if __name__ == "__main__":
    main()
