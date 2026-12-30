### Fixed: a nuclei check without a result is no longer listed as run

- With tools confined to the task's network, nuclei sends only web (HTTP) checks. Checks of other ports and protocols (FTP, SSH, databases, TLS, DNS, JavaScript) never left the sensor, though the job listed them as run. The job now says that they could not be sent, so the platform (a version that reads the list) keeps what was found there before.
- The job's result also lists, by host, the web checks of which not every request was answered. A group of templates that nuclei joined is not listed as a check.
- Re-checking one finding on a confined sensor sends the check through the task's relay also when the job has no web scope. A check that cannot be sent is reported as such, never as fixed.
- A re-check that made no request, or that only the task's relay answered, has no result: it says so, and is not listed as run.
- An error page of the task's own relay (a refused path or destination, a port nothing answers on) no longer counts as the host's answer. Two kinds of web check never reach an `http://` target through the relay and are listed too: a template with a `Host` header of its own, and a request with a space in its address. A host with more unanswered checks than the list holds is a coverage gap (`checks_unanswered`).
- When the id of a check without a result cannot be read from its template, the list counts as not complete: any check of the job may be the one.

### Fixed: raw HTTP checks are sent from a confined sensor

- Some checks that use raw HTTP did not send their requests through a confined sensor; they do now. A scan can send more checks than before; the requests per second and in flight to a host do not change. Scan again after the update to run them.
- A scan no longer gives up on a healthy host because of the sensor's own limits (sdk-go 0.57.0).
