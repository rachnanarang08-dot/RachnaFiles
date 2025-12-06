#!/bin/bash
# deploy.sh - Automate GitHub deployment for PyCharm scripts

# Exit immediately if a command fails
set -e

# Check if a commit message was provided
if [ -z "$1" ]; then
  echo "Usage: ./deploy.sh \"Your commit message\""
  exit 1
fi

COMMIT_MESSAGE="$1"

# Add all changes
echo "Adding files..."
git add .

# Check if there are changes to commit
if git diff --cached --quiet; then
    echo "No changes to commit."
else
    # Commit changes
    echo "Committing changes..."
    git commit -m "$COMMIT_MESSAGE"
fi

# Push to GitHub
echo "Pushing to GitHub..."
git push origin main

echo "Deployment complete!"
