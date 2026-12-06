#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKILL_SOURCE="$SCRIPT_DIR/skills/penetration-testing"
ADAPTERS_DIR="$SCRIPT_DIR/adapters"

INSTALL_ALL=false
PROJECT_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --all)
      INSTALL_ALL=true
      shift
      ;;
    --project)
      if [[ $# -lt 2 ]]; then
        echo "Error: --project requires a directory argument" >&2
        exit 1
      fi
      PROJECT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: ./install.sh [--all] [--project <path>]"
      echo "  (default)        Install globally to Antigravity, Claude Code, .agents, and any detected IDE"
      echo "  --all            Install globally to all supported AI IDE skill directories"
      echo "  --project <dir>  Install .agents/skills + Cursor/Windsurf/Copilot/Cline/Roo rules into a repo"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [[ ! -d "$SKILL_SOURCE" ]]; then
  echo "Error: source skill directory not found at $SKILL_SOURCE" >&2
  exit 1
fi

copy_skill() {
  local target_root="$1"
  local label="$2"
  mkdir -p "$target_root"
  local dest="$target_root/penetration-testing"
  rm -rf "$dest"
  cp -R "$SKILL_SOURCE" "$dest"
  echo "[OK] Installed ($label) -> $dest"
}

if [[ -n "$PROJECT_DIR" ]]; then
  PROJECT_PATH="$(cd "$PROJECT_DIR" && pwd)"
  echo "Installing penetration-testing skill + IDE adapters into project: $PROJECT_PATH"

  copy_skill "$PROJECT_PATH/.agents/skills" "Universal .agents/skills"

  mkdir -p "$PROJECT_PATH/.cursor/rules" \
           "$PROJECT_PATH/.windsurf/rules" \
           "$PROJECT_PATH/.github/instructions" \
           "$PROJECT_PATH/.clinerules" \
           "$PROJECT_PATH/.roo/rules"

  cp "$ADAPTERS_DIR/cursor/penetration-testing.mdc" "$PROJECT_PATH/.cursor/rules/penetration-testing.mdc"
  cp "$ADAPTERS_DIR/windsurf/penetration-testing.md" "$PROJECT_PATH/.windsurf/rules/penetration-testing.md"
  cp "$ADAPTERS_DIR/copilot/penetration-testing.instructions.md" "$PROJECT_PATH/.github/instructions/penetration-testing.instructions.md"
  cp "$ADAPTERS_DIR/AGENTS.md" "$PROJECT_PATH/.clinerules/penetration-testing.md"
  cp "$ADAPTERS_DIR/AGENTS.md" "$PROJECT_PATH/.roo/rules/penetration-testing.md"
  echo "[OK] Installed Cursor, Windsurf, Copilot, Cline, and Roo rules."

  if [[ ! -f "$PROJECT_PATH/AGENTS.md" ]]; then
    cp "$ADAPTERS_DIR/AGENTS.md" "$PROJECT_PATH/AGENTS.md"
    echo "[OK] Created root AGENTS.md -> $PROJECT_PATH/AGENTS.md"
  else
    echo "[SKIP] Root AGENTS.md already exists (preserved)."
  fi
  exit 0
fi

install_if_present() {
  local label="$1"
  local detect_dir="$2"
  local target_root="$3"
  if [[ "$INSTALL_ALL" == "true" ]] || [[ -z "$detect_dir" ]] || [[ -d "$detect_dir" ]]; then
    copy_skill "$target_root" "$label"
  else
    echo "[SKIP] $label not detected (pass --all to force)"
  fi
}

install_if_present "Antigravity"         ""                          "${HOME}/.gemini/config/skills"
install_if_present "Claude Code"         ""                          "${HOME}/.claude/skills"
install_if_present "Universal (.agents)" ""                          "${HOME}/.agents/skills"
install_if_present "Cursor"              "${HOME}/.cursor"           "${HOME}/.cursor/skills"
install_if_present "Codex CLI"           "${HOME}/.codex"            "${HOME}/.codex/skills"
install_if_present "Windsurf"            "${HOME}/.codeium/windsurf" "${HOME}/.codeium/windsurf/skills"
install_if_present "Roo Code"            "${HOME}/.roo"              "${HOME}/.roo/skills"
install_if_present "Cline"               "${HOME}/.cline"            "${HOME}/.cline/skills"
install_if_present "OpenCode"            "${HOME}/.config/opencode"  "${HOME}/.config/opencode/skills"
