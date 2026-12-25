from pathlib import Path
from hashlib import sha256
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

source = Path(r"D:\BlackLedger\Analysis\Crypto\Samples\doc_1.txt.blackledger")
output = Path(r"D:\BlackLedger\Analysis\Crypto\Recovered\doc_1.txt")

key = sha256(b"AtlasFinance_BlackLedger_2024!").digest()
blob = source.read_bytes()

nonce = blob[:12]
ciphertext = blob[12:]

try:
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
except InvalidTag:
    raise SystemExit("ERROR: Authentication failed")

with output.open("xb") as f:
    f.write(plaintext)

print("[+] Decryption successful")
print("[+] GCM authentication: VALID")
print("[+] Encrypted size:", len(blob), "bytes")
print("[+] Recovered size:", len(plaintext), "bytes")
print("[+] SHA256 encrypted:", sha256(blob).hexdigest())
print("[+] SHA256 recovered:", sha256(plaintext).hexdigest())
print("[+] Recovered content:", plaintext.decode("utf-8-sig"))
print("[+] Saved to:", output)
