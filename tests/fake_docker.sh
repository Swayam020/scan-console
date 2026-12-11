#!/bin/bash
# Fake docker for testing install.sh
# Logs exact argv to FAKE_DOCKER_LOG for assertion testing
# Never touches real daemon

log_file="${FAKE_DOCKER_LOG:-/tmp/fake_docker.log}"

# Save command before shift
cmd="$1"

# Log the exact argv as JSON-like for easy parsing
# Format: CMD arg1 arg2 ... (one line per call, args space-separated, quoted if needed)
{
    echo "CMD=$1"
    shift
    for arg in "$@"; do
        echo "ARG=$arg"
    done
    echo "---"
} >> "$log_file"

# Handle EXISTS check (simulates container already present)
if [ "$cmd" = "ps" ]; then
    if [ "${FAKE_EXISTS:-0}" = "1" ]; then
        echo "scan-console"
        exit 0
    else
        exit 1
    fi
fi

# Handle inspect (check if container exists)
if [ "$cmd" = "inspect" ]; then
    if [ "${FAKE_EXISTS:-0}" = "1" ]; then
        echo "scan-console"
        exit 0
    else
        exit 1
    fi
fi

# Handle images check for build
if [ "$cmd" = "images" ]; then
    echo "scan-console"
    exit 0
fi

# Handle rm (always succeeds)
if [ "$cmd" = "rm" ]; then
    exit 0
fi

# Handle rmi (always succeeds)
if [ "$cmd" = "rmi" ]; then
    exit 0
fi

# Handle run -- always succeeds
if [ "$cmd" = "run" ]; then
    # Return a fake container ID
    echo "container-fake-id-12345"
    exit 0
fi

# Handle load (for --image option)
if [ "$cmd" = "load" ]; then
    echo "Loaded image"
    exit 0
fi

# Handle build (just succeed)
if [ "$cmd" = "build" ] || [ "$cmd" = "buildx" ]; then
    echo "Built image"
    exit 0
fi

# Default: succeed
exit 0
