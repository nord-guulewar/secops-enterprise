#!/bin/bash
set -euo pipefail

# [previous setup code ...]

# For local Python development (optional)
if command -v python3.11 &> /dev/null; then
    python3.11 -m venv venv
    source venv/bin/activate
    pip install --upgrade pip
    pip install -r services/playwright/requirements.txt
fi

# For Angular/React local dev
cd web/angular-dashboard && npm install
cd ../react-analytics && npm install