### Added: the setup checks this sensor reports are listed in a contract file

- `testdata/check-registry.json` lists every setup check id and code the sensor reports besides the SDK's (for example `lookup.asn_dataset`). The platform copies it and a contract test there fails until its catalog explains each one, so a check no longer shows "the platform does not know this check yet". A test here fails when a check id or code in the code is missing from the list.
