# The victim's browser (template B): Chromium through Playwright, as an unprivileged user.
# Chromium's own sandbox cannot start under this host's user-namespace restrictions; the
# container's isolation is the sandbox (its own network, no capabilities).
FROM mcr.microsoft.com/playwright/python@sha256:42e251ec3238672c931be6c3565ff279690ae072c3e22058128d0412494f6866
RUN pip install --no-cache-dir --break-system-packages playwright==1.49.1
USER pwuser
WORKDIR /work
