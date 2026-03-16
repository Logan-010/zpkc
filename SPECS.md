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
public | n_recepiants | recepiants | encrypted_chunk
```

- public: (32 byte) public key
- n_recepiants: (8 byte) (u64) number of recepiants
- recepiants: (32 byte) public key followed by XOR encrypted (32 byte) master
  key
- encrypted_chunk: (12 byte) nonce followed by (16 byte) tag followed by up to
  2MB of encrypted (AES-GCM-SIV) data
