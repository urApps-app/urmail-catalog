# urMail Official Extension Catalog

Signed extension catalog (`index.json` + `index.json.sig`) for [urMail.cn](https://github.com/urApps-app/urmail).

## Contents

- `index.json`: Signed catalog index of official `.urplug` plugins and `.urtheme` themes.
- `index.json.sig`: Ed25519 signature over `index.json`, verified by `urmail` using its built-in `OfficialPublicKeyB64`.
- `scripts/build-catalog.py`: Generates `index.json` from built extension archives and signs it with `urmailctl plugin catalog sign`.

## Rebuild & Sign

```bash
python3 scripts/build-catalog.py \
  --urmailctl ../urmail/bin/urmailctl \
  --key ~/.urmail/official-signing.key
```
