### Fixed: an edge in a read-only container starts without extra settings

- The recon tools do not start when they cannot write a settings directory, so an edge with a read-only root file system restarted forever unless `XDG_CONFIG_HOME` and `XDG_CACHE_HOME` pointed at a writable place. The edge now gives them a private directory under `/tmp` when the setting is missing and the home directory cannot be written. What you set yourself stays.
