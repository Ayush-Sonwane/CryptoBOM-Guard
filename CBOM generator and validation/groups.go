package main

// GroupInfo describes a TLS Supported Group (NamedGroup) and how it maps
// into the team's canonical algorithm name and key size.
type GroupInfo struct {
	Name      string
	Algorithm string
	KeySize   *int
}

// namedGroups maps IANA TLS Supported Group IDs (RFC 8446 / RFC 7919 / PQ drafts)
// to their canonical algorithm name and key size in bits.
// Hybrid post-quantum groups report ML-KEM with a nil key size.
var namedGroups = map[uint16]GroupInfo{
	// Elliptic curves (ECDHE)
	0x0017: {Name: "secp256r1", Algorithm: AlgECDH, KeySize: intPtr(256)},
	0x0018: {Name: "secp384r1", Algorithm: AlgECDH, KeySize: intPtr(384)},
	0x0019: {Name: "secp521r1", Algorithm: AlgECDH, KeySize: intPtr(521)},
	0x001D: {Name: "x25519", Algorithm: AlgECDH, KeySize: intPtr(256)},
	0x001E: {Name: "x448", Algorithm: AlgECDH, KeySize: intPtr(448)},

	// Finite-field Diffie-Hellman groups (RFC 7919)
	0x0100: {Name: "ffdhe2048", Algorithm: AlgDH, KeySize: intPtr(2048)},
	0x0101: {Name: "ffdhe3072", Algorithm: AlgDH, KeySize: intPtr(3072)},
	0x0102: {Name: "ffdhe4096", Algorithm: AlgDH, KeySize: intPtr(4096)},
	0x0103: {Name: "ffdhe6144", Algorithm: AlgDH, KeySize: intPtr(6144)},
	0x0104: {Name: "ffdhe8192", Algorithm: AlgDH, KeySize: intPtr(8192)},

	// Hybrid post-quantum key exchange groups
	0x11EC: {Name: "X25519MLKEM768", Algorithm: AlgMLKEM, KeySize: nil},
	0x11EB: {Name: "SecP256r1MLKEM768", Algorithm: AlgMLKEM, KeySize: nil},
	0x11ED: {Name: "SecP384r1MLKEM1024", Algorithm: AlgMLKEM, KeySize: nil},
	0x6399: {Name: "X25519Kyber768Draft00", Algorithm: AlgMLKEM, KeySize: nil},
}

// LookupNamedGroup resolves a 16-bit TLS NamedGroup ID.
// Returns a copy of KeySize so callers cannot mutate the shared table.
func LookupNamedGroup(id uint16) (GroupInfo, bool) {
	info, ok := namedGroups[id]
	if !ok {
		return GroupInfo{}, false
	}
	info.KeySize = copyIntPtr(info.KeySize)
	return info, true
}
