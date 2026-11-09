# OPSEC and legal

- Run only on systems and accounts you are authorized to assess.
- Use isolated lab VMs with controlled egress for malware samples.
- Do not commit live tokens, webhooks, or samples to public repositories.
- Live Telegram/Discord/GitHub API probes are disabled in this release; any future
  server-side probes require documented authorization and kill switches.
