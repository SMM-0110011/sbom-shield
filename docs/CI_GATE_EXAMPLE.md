# Using the SBOMShield CI gate

1. In SBOMShield open **Policy & Team** and choose what blocks a build (the lowest severity that fails, known-exploited CISA KEV findings, high-risk licenses, and whether accepted-risk findings are ignored). Save.
2. Rotate or create the CI key and copy it (it is shown once). Store it as a secret named `SBOMSHIELD_KEY` in your CI system. Never commit it.
3. Add a step after your dependency install.

## GitHub Actions
```yaml
- name: SBOMShield gate
  run: |
    status=$(curl -s -o gate.json -w "%{http_code}" \
      -H "x-api-key: ${{ secrets.SBOMSHIELD_KEY }}" \
      -F "lockfile=@package-lock.json" \
      https://YOUR-SBOMSHIELD-HOST/api/ci/scan)
    cat gate.json
    [ "$status" = "200" ]
```

## Answers
- `200` `{"gate":"passed"}`: the build may continue.
- `422` `{"gate":"failed","reason":"Blocked: ...","reasons":[...],"policy":{...}}`: the build is stopped; `policy` shows the rules used.
- `403` wrong key, `400` unreadable file, `413` file over 10 MB, `502` vulnerability service unreachable (the scan is not reported as clean).
