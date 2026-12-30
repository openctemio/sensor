### Fixed: a nuclei check that could not be sent is no longer listed as run

- With tools confined to the task's network, nuclei sends only web (HTTP) checks. Checks of other ports and protocols (FTP, SSH, databases, TLS, DNS, JavaScript) never left the sensor, though the job listed them as run. The job now says that they could not be sent, so the platform (a version that reads the list) keeps what was found there before.
- The job's result also lists the web checks none of whose requests a host answered, by host.
- Re-checking one finding on a confined sensor sends the check through the task's relay also when the job has no web scope. A check that cannot be sent is reported as not checked, never as fixed.
