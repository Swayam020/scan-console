#!/bin/bash
# Fake docker for testing install.sh
# Logs argv to FAKE_DOCKER_LOG, never touches real daemon

log_file="${FAKE_DOCKER_LOG:-/tmp/fake_docker.log}"

# Log the call
echo "CALL $*" >> "$log_file"

# Handle EXISTS check (simulates container already present)
if [ "$1" = "ps" ] || [ "$1" = "inspect" ]; then
    if [ "${FAKE_EXISTS:-0}" = "1" ]; then
        echo "scan-console-client"
        exit 0
    else
        exit 1
    fi
fi

# Handle images check for build
if [ "$1" = "images" ]; then
    echo "scan-console-client"
    exit 0
fi

# Handle rm (always succeeds)
if [ "$1" = "rm" ]; then
    exit 0
fi

# Handle rmi (always succeeds)
if [ "$1" = "rmi" ]; then
    exit 0
fi

# Handle run --pass always succeeds
if [ "$1" = "run" ]; then
    # In dry-run mode, just succeed
    exit 0
fi

# Handle build (just succeed)
if [ "$1" = "build" ] || [ "$1" = "buildx" ]; then
    exit 0
fi

# Default: succeed
exit 0
