# Certificate details (sanitized -- no private keys)

| Subject CN | Issuer CN | Serial | Not before | Not after | Key | Key usage | EKU | Profile | Status | SHA-256 fingerprint |
|---|---|---|---|---|---|---|---|---|---|---|
| Dhrubotara Lab Root CA R1 | Dhrubotara Lab Root CA R1 | `1c0d85e6e6534005...` | 2026-12-03 | 2036-11-30 | ec-p384 | key_cert_sign, crl_sign | - | root | valid | `761064a0c393dd96d7cd87766e8d465e...` |
| Dhrubotara Lab Issuing CA 1 | Dhrubotara Lab Root CA R1 | `1e5f970f2531f67f...` | 2026-12-03 | 2031-12-02 | ec-p384 | digital_signature, key_cert_sign, crl_sign | - | issuing CA | valid | `8ff4f296ca725a7d3e6e53077a00ee64...` |
| ocsp.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `4f1d1cbc09dcfb35...` | 2026-12-03 | 2027-01-02 | ec-p256 | digital_signature | OCSPSigning | ocsp-responder | valid | `8e576269bded4dfe49e7de9ae957c253...` |
| tsa.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `3331511dab177e62...` | 2026-12-03 | 2027-12-03 | rsa-3072 | digital_signature | timeStamping | tsa | valid | `e0a1a510aa5eca58ca5c0a06c5c9919e...` |
| portal.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `2bde6a24a31206e3...` | 2026-12-03 | 2027-03-03 | ec-p256 | digital_signature | serverAuth | tls-server | valid | `c491e0ff82adf1e990331679bd806b23...` |
| upload.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `17a54a83d2c9bc4c...` | 2026-12-03 | 2027-03-03 | ec-p256 | digital_signature | serverAuth | tls-server | valid | `80c25672457eecfe64e5ad6ecdd5b911...` |
| branch-01.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `2ddf9c2a7de4f1f7...` | 2026-12-03 | 2027-06-01 | ec-p256 | digital_signature | clientAuth | branch-client | valid | `cc80ae194f876f25273a27d09423e2ce...` |
| branch-02.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `15b01bbb75900507...` | 2026-12-03 | 2027-06-01 | ec-p256 | digital_signature | clientAuth | branch-client | valid | `e837eaf495bb1301597045207e14cacf...` |
| branch-03.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `245d252910f5b262...` | 2026-12-03 | 2027-06-01 | ec-p256 | digital_signature | clientAuth | branch-client | valid | `ec4bba4c79cb17db7f734430986eeaef...` |
| pathologist.a@dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `1cd85e297465e45a...` | 2026-12-03 | 2027-12-03 | rsa-3072 | digital_signature, content_commitment | Unknown OID | doc-signing | valid | `7f56d9613e55cabcf51cf174cc014d23...` |
| pathologist.b@dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `35ae4287fb111520...` | 2026-12-03 | 2027-12-03 | rsa-3072 | digital_signature, content_commitment | Unknown OID | doc-signing | valid | `32fbe6629d0e2f1b5103a262ff577ec4...` |
| branch-08.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `49af64af0a18f397...` | 2026-12-03 | 2027-06-01 | ec-p256 | digital_signature | clientAuth | branch-client | revoked | `f999d65425f91704ccca58229ecf680b...` |
| branch-07.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `77a7fbf331291642...` | 2026-12-03 | 2027-03-03 | ec-p256 | digital_signature | serverAuth | tls-server | valid | `98e2625436dcc00fcf2770089e044d68...` |
| branch-09.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `1b8478f643678078...` | 2026-10-04 | 2026-11-03 | ec-p256 | digital_signature | clientAuth | branch-client | valid | `250b58638ecce4771d0a14b51c188f83...` |
| branch-04.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `4d88359b4da63793...` | 2026-12-03 | 2026-12-13 | ec-p256 | digital_signature | clientAuth | branch-client | valid | `dd9ea3582a5475d9e66a3b3ce1476375...` |

## Private-key protection (no key material)

| Key file | Format | Size (bytes) |
|---|---|---|
| fixtures/branch-07-wrong-profile/client.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| fixtures/branch-08-revoked/client.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| fixtures/branch-09-expired/client.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| fixtures/rogue/rogue-client.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| fixtures/rogue/rogue-portal.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| hosts/branch-01/client.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| hosts/branch-02/client.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| hosts/branch-03/client.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| hosts/branch-04/client.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| hosts/head-office/portal.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| hosts/head-office/upload.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| hosts/pathologists/dr-a/signing.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 2666 |
| hosts/pathologists/dr-b/signing.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 2666 |
| issuing-ca/issuing.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 477 |
| issuing-ca/ocsp-responder.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| issuing-ca/tsa.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 2666 |
| root-ca/root.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 477 |
