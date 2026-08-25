#!/usr/bin/env bash
# ==============================================================================
# Nexus Cloud: Native Single-Process Server Launcher (No Docker Required)
# ==============================================================================

set -e

# Detect script directory
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
cd "$SCRIPT_DIR"

export PYTHONPATH="$SCRIPT_DIR"
export PORT="${PORT:-8080}"
export HOST="${HOST:-0.0.0.0}"

echo "================================================================="
echo "⚡ Nexus Cloud: Starting Native Engine (Zero-Docker Lightweight)"
echo "================================================================="

# Check Python version
if ! command -v python3 &> /dev/null; then
    echo "❌ Python 3 is required but not installed. Please install Python 3.10+."
    exit 1
fi

echo "✓ Python Version: $(python3 --version)"
echo "✓ Memory Footprint: ~25 MB RAM (Native Python Process)"
echo "✓ Local Dashboard: http://localhost:${PORT}"
echo "-----------------------------------------------------------------"

# Run web gateway directly
exec python3 nexus_engine/web/server.py
