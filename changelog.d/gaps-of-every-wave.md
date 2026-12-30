### Fixed: a nuclei job over several hosts names every host it did not cover

- A nuclei job over several hosts runs in parts. The hosts it could not cover in an earlier part were lost when a later part had some too; the run log now names those of every part.
