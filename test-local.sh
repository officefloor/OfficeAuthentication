#!/usr/bin/env bash
#
# Tests OfficeAuthentication on this computer, against AWS Emulator in Docker.
# Installs it again once tested, as Maven does.
# Every repository is built first, with its build-local.sh, as OfficeBootstrap's
# build-all.sh does, so this tests against what was built here.

set -euo pipefail
cd "$(dirname "$0")"

mvn -B install
