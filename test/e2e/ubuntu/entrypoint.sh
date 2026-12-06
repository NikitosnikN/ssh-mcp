#!/bin/bash
set -eu

# Authorized key: env var wins, otherwise a mounted file.
if [ -n "${SSH_AUTHORIZED_KEY:-}" ]; then
	printf '%s\n' "$SSH_AUTHORIZED_KEY" >/root/.ssh/authorized_keys
elif [ -f /authorized_keys ]; then
	cp /authorized_keys /root/.ssh/authorized_keys
else
	echo "entrypoint: set SSH_AUTHORIZED_KEY or mount /authorized_keys" >&2
	exit 1
fi
chmod 600 /root/.ssh/authorized_keys
install -o e2e -g e2e -m 600 /root/.ssh/authorized_keys /home/e2e/.ssh/authorized_keys

ssh-keygen -A >/dev/null
mkdir -p /run/sshd

# Foreground, logging to stderr (docker logs).
exec /usr/sbin/sshd -D -e
