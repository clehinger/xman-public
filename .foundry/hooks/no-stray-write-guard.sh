#!/usr/bin/env bash
# Guard: block an agent from writing a file under ~/Development that is not inside a
# git repository. Runs as a PreToolUse hook on the file-writing tools (Write, Edit,
# NotebookEdit).
# Christian, 2026-12-03: sessions left reports, exports and copies in the root of
# Development, outside every repository, where nothing keeps or reviews them. A file
# an agent writes belongs in a repository or in the session's own scratch folder.
# Limit: this sees the file tools only. A file written by a shell command is not seen.

set -euo pipefail

INPUT=$(cat)
FILE=$(jq -r '.tool_input.file_path // .tool_input.notebook_path // ""' <<<"$INPUT")
CWD=$(jq -r '.cwd // ""' <<<"$INPUT")
ROOT="${STRAY_WRITE_ROOT:-$HOME/Development}"
ROOT="${ROOT%/}"

[ -n "$FILE" ] || exit 0
case "$FILE" in
  /*) ;;
  *) FILE="${CWD:-$PWD}/$FILE" ;;
esac

# Only files under the Development folder are checked.
case "$FILE" in
  "$ROOT"/*) ;;
  *) exit 0 ;;
esac

# Agent configuration at the top of Development is not a stray file.
case "$FILE" in
  "$ROOT"/.claude/*) exit 0 ;;
esac

# Inside a repository or a worktree (a `.git` folder or file in a parent below the
# root): allowed.
DIR=$(dirname "$FILE")
while [ "$DIR" != "$ROOT" ] && [ "$DIR" != "/" ] && [ "$DIR" != "." ]; do
  if [ -e "$DIR/.git" ]; then
    exit 0
  fi
  DIR=$(dirname "$DIR")
done

REASON="Writing $FILE is blocked: it is under $ROOT but not inside a git repository. Write the file inside the repository it belongs to, or in the scratch folder of this session."
jq -n --arg r "$REASON" '{decision:"block",reason:$r}'
exit 0
