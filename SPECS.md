private key:

```
private | public | checksum
```

- private: (32 byte) private key seed
- public: (32 byte) public key
- checksum: (32 byte) Blake3-256( private | public )

---

public key:

```
public
```

- public: (32 byte) public key

---

encrypted file:

```
public | nonce | n_recepiants | recepiants | encrypted_chunk(s)
```

- public: (32 byte) public key
- nonce: (32 byte) random number
- n_recepiants: (8 byte) (u64) number of recepiants
- recepiants: (32 byte) public key followed by XOR (Blake3-Derive-256(context,
  nonce | dh shared secret)) encrypted (32 byte) master key
- encrypted_chunk: (12 byte) nonce followed by (16 byte) tag followed by up to
  2MB of encrypted (AES-GCM-SIV) data
