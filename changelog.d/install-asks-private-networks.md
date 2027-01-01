### Behaviour change: the install script asks whether this host may scan private networks

- The script of `openctemio-sensor install ... | sh` asks one question on the
  host's terminal, and Enter means yes: the sensor may then scan private
  networks (`/etc/openctem/allow-private`). Answer `n` to keep them off.
- Without a terminal (a pipeline, a configuration tool) nothing is asked and
  private networks stay off, as before. No flag, variable or join value
  answers the question.
