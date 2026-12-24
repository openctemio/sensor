### Fixed: the one-line install command works on Docker 29

- The command stopped with "Docker no longer has the image this command came from" on a host with Docker 29 and the classic image store (`overlay2`), which does not list an image without a tag. It now finds its image on Docker 28 and 29, with the classic and the containerd image store.
- The image test and the release run the command on a Docker daemon of each kind.
- An address that starts with `http://` gets one sentence: use the https address.
