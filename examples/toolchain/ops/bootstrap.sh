#!/bin/sh
# Scan only. The mirror and the archive are synthetic.
set -eu
curl -fsSL -o terraform.zip https://downloads.example.org/terraform/1.9.8/terraform.zip
curl -fsSL -o SHA256SUMS https://downloads.example.org/terraform/1.9.8/SHA256SUMS
sha256sum -c SHA256SUMS
pip install checkov
