"""Every commit in this history is his, by author and by committer.

The rule is his: author and committer are Venkata Satya Samrudh Dwivedula
<samrudhdwivedula12@gmail.com>, with no agent, bot or tool name in either field.
It broke here once already - a fresh clone with no local identity inherited the
tool identity configured at the system level and committed as that - and the only
reason it was caught is that the committer line was read back by hand.

This is that reading, for the whole history, in the place the other checks run:

    python3 scripts/check_commit_identity.py                 # the whole history
    python3 scripts/check_commit_identity.py --limit 20      # a shorter window
    python3 scripts/check_commit_identity.py --staged-identity

A window is the wrong default. It reads the recent commits and skips the old
ones, and on a long session the commit that matters is the one it did not look
at. CI checks out the full history (fetch-depth: 0) so this reads the same thing
there as it does here.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

NAME = "Venkata Satya Samrudh Dwivedula"
EMAIL = "samrudhdwivedula12@gmail.com"

# Other names that are still him, each valid only with EMAIL: the GitHub handle the
# web editor writes, and his first name alone, which an earlier commit used. The
# email check is unconditional, so any of these with another address still fails.
# Known history, recorded so a future sweep reads it here instead of rediscovering it and
# worrying: c60e052 and fcf57d5 (25 Dec) carry the name "Samrudh2006" with his Gmail
# address, from before the identity was set anywhere. The address is his, so they are his;
# a name variant is cosmetic and the address is identity. Nothing else in this history
# needs that allowance.
ALSO_HIS_NAMES = ("Samrudh2006", "Samrudh")

# GitHub's web-flow identity, which is the committer on a pull-request merge made in
# the browser. That is the forge recording a merge, not a person or a tool taking
# credit, and rewriting merge history to remove it would be worse than allowing it.
# Allowed as a committer only: an author line with it is still refused.
MERGE_COMMITTER = ("GitHub", "noreply@github.com")

# Names that mean something other than him wrote the commit. Word boundaries, so
# the word agent in a subject line about agent traces is fine; a tool's own name
# as the author is not.
FORBIDDEN = re.compile(r"\b(instinct|agent|claude|copilot|openai|anthropic|bot|gpt|llm)\b", re.I)


def problems(name, email, role, ref=""):
    """Everything wrong with one identity, as sentences a person can act on."""
    found = []
    if email != EMAIL:
        found.append("%s %s has email %s, not %s" % (ref, role, email, EMAIL))
    if name != NAME and name not in ALSO_HIS_NAMES:
        found.append("%s %s is %r, not %r" % (ref, role, name, NAME))
    elif FORBIDDEN.search(name):
        found.append("%s %s is %r, which names a tool rather than a person" % (ref, role, name))
    return found


def git(*args):
    return subprocess.run(
        ["git"] + list(args), cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout


def history(limit=None):
    """(sha, author name, author email, committer name, committer email) per commit."""
    args = ["log", "--format=%H%x00%an%x00%ae%x00%cn%x00%ce"]
    if limit:
        args.append("--max-count=%d" % limit)
    rows = []
    for line in git(*args).splitlines():
        if line.strip():
            rows.append(line.split("\x00"))
    return rows


def shallow_clone(root: str = ROOT) -> bool:
    """True when this clone cannot see its own history.

    A shallow clone answers with the commits it has and reads green while seeing one: a true
    number and a false claim. Measured across the fleet on 2026-12-31, four repositories did
    exactly that in a --depth 1 checkout. Refusing is the third answer, and it is exit 3 so a
    harness can tell "cannot decide" from "the code is wrong".
    """
    out = subprocess.run(["git", "-C", root, "rev-parse", "--is-shallow-repository"],
                         capture_output=True, text=True)
    return out.stdout.strip() == "true"


def coauthor_problems():
    """A Co-Authored-By trailer names a second author, and no commit here has one."""
    out = git("log", "--format=%H%x00%B%x00END")
    found = []
    for chunk in out.split("\x00END\x00"):
        if not chunk.strip():
            continue
        sha, _, body = chunk.partition("\x00")
        for line in body.splitlines():
            if line.strip().lower().startswith("co-authored-by:"):
                found.append("commit %s carries a co-author trailer (%s); every commit here is "
                             "his alone" % (sha[:10], line.strip()[:60]))
                break
    return found


def tag_problems():
    """An annotated tag has its own tagger, and the commit check does not cover it.

    sakshi's v0.1.0 was created by an agent identity while the commit it pointed at was
    clean, so a tag is read here rather than assumed to inherit its commit's identity.
    """
    out = git("for-each-ref", "refs/tags",
              "--format=%(refname:short)%00%(taggername)%00%(taggeremail)")
    found = []
    for line in out.splitlines():
        if not line.strip():
            continue
        name, _, rest = line.partition("\x00")
        tagger_name, _, tagger_email = rest.partition("\x00")
        if not tagger_email.strip():
            continue  # a lightweight tag has no tagger of its own
        found += problems(tagger_name, tagger_email.strip("<> "), "tagger", "tag " + name)
    return found


def taggers():
    out = git("for-each-ref", "refs/tags",
              "--format=%(refname:short) by %(taggername) %(taggeremail)")
    return ", ".join(line for line in out.splitlines() if line.strip())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=None, help="only the newest N commits")
    parser.add_argument(
        "--staged-identity",
        action="store_true",
        help="report the identity a commit made here would carry right now",
    )
    args = parser.parse_args()
    if not getattr(args, "staged_identity", False) and shallow_clone():
        # The scope is named, not formatted from a flag: a refusal with a number in it can print
        # a wrong one, and this branch is only reached by a reader in a fresh shallow clone.
        print("REFUSED: this clone is shallow, so the commits in this clone are not the history "
              "this check reads. A shallow clone answers with the commits it has and reads green "
              "while seeing one. Fetch the full history - actions/checkout with fetch-depth: 0, "
              "or git fetch --unshallow - and run again.", file=sys.stderr)
        return 3

    if not os.path.isdir(os.path.join(ROOT, ".git")):
        # A 0 here says "nothing to report" and "everything fine" with the same byte, and only
        # the second is a check. There is no history in this tree, so the identity it exists to
        # read was not read: cannot decide, with the reason.
        print("cannot decide: not a git checkout, so there is no history to read and no identity "
              "to check", file=sys.stderr)
        return 3

    if args.staged_identity:
        name = git("config", "user.name").strip()
        email = git("config", "user.email").strip()
        found = problems(name, email, "identity configured here", "HEAD")
        if found:
            print("this clone would commit as the wrong identity:")
            for line in found:
                print("  " + line)
            print("\ncommit with -c user.name and -c user.email, or set them repo-locally")
            return 1
        print("this clone would commit as %s <%s>" % (name, email))
        return 0

    rows = history(args.limit)
    if not rows:
        print("FAIL: no commits to read")
        return 1

    failures = []
    merges = 0
    for sha, author_name, author_email, committer_name, committer_email in rows:
        ref = sha[:7]
        failures.extend(problems(author_name, author_email, "author", ref))
        if (committer_name, committer_email) == MERGE_COMMITTER:
            merges += 1
        else:
            failures.extend(problems(committer_name, committer_email, "committer", ref))

    failures.extend(coauthor_problems())
    failures.extend(tag_problems())

    if failures:
        print("%d commits read, %d identity problems:" % (len(rows), len(failures)))
        for line in failures[:40]:
            print("  " + line)
        if len(failures) > 40:
            print("  ... and %d more" % (len(failures) - 40))
        return 1

    tags = taggers()
    print(
        "%d commits read, author and committer are his on every one"
        % len(rows)
        + (" (%d web-flow merge committers allowed)" % merges if merges else "")
        + "; no co-author trailer; "
        + ("tag identity: " + tags if tags else "no tag to check")
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
