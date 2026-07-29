#!/bin/bash
# install-obsidian-development-log-hook.sh
# Project: whmcs-turnstile

set -e
PROJECT_NAME="whmcs-turnstile"
VAULT_PATH="/home/github/projects/obsidian-vault"
VAULT_FOLDER="whmcs-turnstile"
LOG_FILE="$VAULT_PATH/01 - Projects/$VAULT_FOLDER/Development_Log.md"

echo "Installing Obsidian Development Log hook for $PROJECT_NAME..."

HOOK_PATH=".git/hooks/post-commit"

cat > "$HOOK_PATH" << 'HOOKEOF'
#!/bin/bash
set -e
VAULT_PATH="/home/github/projects/obsidian-vault"
VAULT_FOLDER="whmcs-turnstile"
LOG_FILE="$VAULT_PATH/01 - Projects/$VAULT_FOLDER/Development_Log.md"

COMMIT_HASH=$(git log -1 --pretty=format:%H)
COMMIT_DATE=$(git log -1 --pretty=format:%ci | cut -d' ' -f1)
COMMIT_TIME=$(git log -1 --pretty=format:%ci | cut -d' ' -f2 | cut -d':' -f1-2)
COMMIT_MSG=$(git log -1 --pretty=format:%s)
MODIFIED_FILES=$(git log -1 --pretty=format: --name-only | head -20)

{
    echo ""
    echo "### 🛠️ Commit: $COMMIT_HASH ([[$COMMIT_DATE]] $COMMIT_TIME)"
    echo "**Üzenet:** $COMMIT_MSG"
    echo ""
    echo "**Módosított fájlok:**"
    echo "$MODIFIED_FILES" | sed 's/^/- /'
    echo ""
    echo "---"
} >> "$LOG_FILE"

echo "Obsidian Development Log updated for commit $COMMIT_HASH"
HOOKEOF

chmod +x "$HOOK_PATH"
echo "Hook installed."