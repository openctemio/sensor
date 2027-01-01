### Security: web templates contact only the target

- A web scan template that takes a value from a page no longer sends it to a
  host other than the target. Such templates are excluded from every scan and
  re-verification, and no setting brings them back. This also applies to
  updated, local and custom template sets, which are checked when they run.
- Behaviour change: the excluded templates report nothing, including the key
  checks among them. Organization templates that send page values to another
  host no longer run.
- Each run reads the templates it loads first: a few seconds of CPU and about
  300 MB of memory.
