### Fixed: a nuclei check without a result is no longer listed as run

- With tools confined to the task's network, nuclei sends only web (HTTP) checks. Checks of other ports and protocols (FTP, SSH, databases, TLS, DNS, JavaScript) never left the sensor, though the job listed them as run. The job now says that they could not be sent, so the platform (a version that reads the list) keeps what was found there before.
- The job's result also lists the web checks none of whose requests a host answered, by host. A group of templates that nuclei joined is not listed as a check.
- Re-checking one finding on a confined sensor sends the check through the task's relay also when the job has no web scope. A check that cannot be sent is reported as such, never as fixed.
- A re-check that made no request, or that only the task's relay answered, has no result: it says so, and is not listed as run.
- A web check that asked a port which never answered during the job is listed as unanswered for that host, also when another port answered or the task's relay sent its own error page. The other checks of the host are not affected.
- A nuclei job over several hosts reports the hosts it could not cover in every part of the job. Those of an earlier part were lost when a later one had some too.
