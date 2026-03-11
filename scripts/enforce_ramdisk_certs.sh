#!/usr/bin/env sh
set -eu

CERT_DIR="${1:-/mnt/ramdisk_certs}"
CERT_UID="${2:-10001}"
CERT_GID="${3:-10001}"

if [ ! -d "$CERT_DIR" ]; then
  echo "error: cert dir not found: $CERT_DIR" >&2
  exit 1
fi

chown "${CERT_UID}:${CERT_GID}" "$CERT_DIR"
chmod 700 "$CERT_DIR"

if [ -f "$CERT_DIR/tls.key" ]; then
  chown "${CERT_UID}:${CERT_GID}" "$CERT_DIR/tls.key"
  chmod 400 "$CERT_DIR/tls.key"
fi

if [ -f "$CERT_DIR/tls.crt" ]; then
  chown "${CERT_UID}:${CERT_GID}" "$CERT_DIR/tls.crt"
  chmod 444 "$CERT_DIR/tls.crt"
fi

if [ -f "$CERT_DIR/ca.crt" ]; then
  chown "${CERT_UID}:${CERT_GID}" "$CERT_DIR/ca.crt"
  chmod 444 "$CERT_DIR/ca.crt"
fi

echo "cert permissions hardened for ${CERT_DIR}"
