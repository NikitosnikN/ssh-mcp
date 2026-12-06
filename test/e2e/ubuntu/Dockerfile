# sshd target for the ssh-mcp e2e suite. Root logs in by public key only; the
# key is injected at container start from the SSH_AUTHORIZED_KEY env var or a
# file mounted at /authorized_keys.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      openssh-server bash coreutils procps curl bubblewrap ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd /root/.ssh \
 && chmod 700 /root/.ssh

# Unprivileged login used by the signal/timeout test: sshd ignores SSH signal
# requests for root logins (no post-auth privilege separation), so killing a
# timed-out command can only be verified as a regular user.
RUN useradd -m -s /bin/bash e2e \
 && mkdir -p /home/e2e/.ssh \
 && chown e2e:e2e /home/e2e/.ssh \
 && chmod 700 /home/e2e/.ssh \
 && usermod -p '*' e2e

# Public key authentication only.
RUN printf '%s\n' \
      'PermitRootLogin prohibit-password' \
      'PasswordAuthentication no' \
      'KbdInteractiveAuthentication no' \
      'PubkeyAuthentication yes' \
      'UsePAM no' \
      'PrintMotd no' \
      > /etc/ssh/sshd_config.d/10-e2e.conf

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
