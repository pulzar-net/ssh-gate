FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . \
    && useradd --create-home --uid 10017 sshgate \
    && mkdir -p /etc/ssh-gate && chown sshgate /etc/ssh-gate
USER sshgate
# No host key in the image: mount one at /etc/ssh-gate/ssh_host_ed25519_key,
# or set HOST_KEY_GENERATE=true to try it out.
# 2222 is SSH (publish it as 22); 2223 answers /health.
EXPOSE 2222 2223
ENTRYPOINT ["ssh-gate"]
