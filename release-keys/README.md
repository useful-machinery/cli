# CLI archive signing keys

This directory holds one `<key id>.pem` public key for each key that has signed
a CLI archive. The key id is the lowercase hexadecimal SHA-256 of the public
key's DER SubjectPublicKeyInfo.

The directory has no keys until the first public key is published.
