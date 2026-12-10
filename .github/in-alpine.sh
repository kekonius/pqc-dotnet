#!/bin/sh
# Runs one command in the .NET 10 Alpine SDK image (OpenSSL 3.5) with PQC_REQUIRED=1,
# the repo mounted at /repo and the NuGet cache shared between steps.
set -eu
image="${SDK_IMAGE:-mcr.microsoft.com/dotnet/sdk:10.0-alpine}"
mkdir -p "${HOME}/.nuget/packages"
exec docker run --rm \
  -e PQC_REQUIRED=1 \
  -e DOTNET_CLI_TELEMETRY_OPTOUT=1 \
  -e DOTNET_NOLOGO=1 \
  -v "${PWD}:/repo" \
  -v "${HOME}/.nuget/packages:/root/.nuget/packages" \
  -w /repo \
  "$image" "$@"
