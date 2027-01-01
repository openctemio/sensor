### Added: check for JavaScript source maps served next to a script

- Web scans of the sensor's own template set report a script of the page whose
  source map is served next to it. Only scripts named by a path on the target
  are asked for; a script on another host is not requested.
