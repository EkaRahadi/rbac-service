#!/bin/sh
# Generates a local dev RS256 key pair.
# private.pem -> copy to user_service. public.pem -> stays in rbac_service/keys/
# NEVER commit private.pem.
set -e
mkdir -p keys
openssl genrsa -out keys/private.pem 2048
openssl rsa -in keys/private.pem -pubout -out keys/public.pem
echo "Done. Copy keys/private.pem to user_service. Never commit it."
