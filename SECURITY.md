# Security policy

This project is a release candidate, not an audited security appliance. Only run it on a trusted LAN. HTTP Basic authentication and the setup portal are not encrypted. Configure unique web and OTA credentials before deployment. Never expose the dashboard, DNS service or OTA interface directly to the internet. Review router settings and maintain a recovery path.

Use GitHub's private vulnerability reporting if enabled, rather than opening a public issue with exploit details, passwords or device data. If unavailable, ask the maintainer for a private reporting channel without including sensitive information in a public issue. No response-time guarantee is made.

Do not distribute binaries built with real Wi-Fi, web or OTA credentials. If credentials have been shared or committed, rotate them; adding a file to .gitignore does not erase Git history. Use only trusted locally generated blocklists. Remote updates are disabled; manual OTA requires compatible firmware and stable power.
