### Added: DNS posture lookups for the platform (check.dns_posture@1)

- A shared (platform) sensor with a pinned job-signing key now answers the platform's DNS posture lookups, in every profile but relay: for one organization's registered domain and names under it, where they point, whether delegations answer, and the mail, DNSSEC, CAA and DKIM records. The answers are raw; the platform judges them.
- New settings `SENSOR_DNS_POSTURE` (`auto`, `0`, `1`) and `SENSOR_DNS_RESOLVER` (default: the host's resolvers). A host without a readable resolver starts as before, with the lookups off and one line that says why.
- The sensor needs port 53 (UDP and TCP) to its resolver, and to public name servers for a delegation that fails. A name server with a private or reserved address is never asked.
- The config report has a check of that resolver: whether it answers and validates DNSSEC.
