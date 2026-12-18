# Disclaimer

This page is general information, not legal advice. When in doubt about a scan, ask the owner of the system first and get the answer in writing.

## Authorization

Run Site Audit only against websites and hosts that you own or that you have explicit permission to test, within the scope of that permission (domains, ports, times, request rate). A public bug bounty programme is permission only for what its scope lists.

Probing systems without permission can be a criminal offence, even when nothing is changed or taken:

- **Netherlands:** intentionally and unlawfully accessing a computer system is *computervredebreuk* (article 138ab of the Wetboek van Strafrecht). Seriously disrupting a system, for example by flooding it with requests, is covered by article 138b.
- **Elsewhere:** comparable laws apply, such as the Computer Fraud and Abuse Act in the United States and the Computer Misuse Act 1990 in the United Kingdom.

Port scans and URL discovery do not break into anything, but they can still breach a site's terms of use or a hosting provider's policy, and can trigger an intrusion alarm at the other end. Keep the default request limits unless the owner agrees to more.

## Reports and personal data

Reports and the interactive history can contain URLs, IP addresses, response headers and, if you pass them, credentials. When you scan on behalf of an organization, these can be personal data under the GDPR; store, share and delete them under that organization's policy. See [SECURITY.md](https://github.com/Dantdmnl/site-audit/blob/main/SECURITY.md) for how Site Audit redacts and stores them.

## No warranty

Site Audit is provided under the [MIT License](https://github.com/Dantdmnl/site-audit/blob/main/LICENSE), without warranty of any kind. A report describes what the selected checks observed; it is not a security certification, and a clean report does not mean a site is secure. You are responsible for how you use the tool and for what you do with its results.
