### Added: results say what each job sent

- A result carries `run_log`: per host the number of requests and connections,
  the first and last time and the answers by status class, and the ids of the
  checks that ran (every nuclei template that sent a request, also when nothing
  matched, and the httpx probes; the nuclei list on Linux only). The platform uses it to answer "was this
  traffic yours?". No URL, header, body or credential is in it. Older platforms
  ignore it; nothing to configure.
