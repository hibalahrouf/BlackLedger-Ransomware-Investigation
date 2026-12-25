rule Crypto_Markers {
  strings:
    $sbox = { 63 7C 77 7B F2 6B 6F C5 }
    $chacha = "expand 32-byte k"
  condition:
    any of them
}
