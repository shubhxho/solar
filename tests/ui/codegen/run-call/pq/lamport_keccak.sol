//@ run-call: roundTrip 0x00000000000000000000000000000000000000000000000000000000000000aa, 0x1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8 => true
//@ run-call: roundTrip 0x0000000000000000000000000000000000000000000000000000000000000001, 0x0000000000000000000000000000000000000000000000000000000000000000 => true
//@ run-call: roundTrip 0x0000000000000000000000000000000000000000000000000000000000000002, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff => true
//@ run-call: forgedPreimage 0x00000000000000000000000000000000000000000000000000000000000000aa, 0x1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8, 0 => false
//@ run-call: forgedPreimage 0x00000000000000000000000000000000000000000000000000000000000000aa, 0x1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8, 255 => false
//@ run-call: otherDigest 0x00000000000000000000000000000000000000000000000000000000000000aa, 0x1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8 => false

// A Lamport one-time signature over keccak256: a hash-based scheme that Shor's algorithm does not
// break. It is here as a worked example for the pq-lint docs and as a codegen test with a lot of
// hashing and fixed-size memory arrays. One key signs exactly one digest; reusing it leaks it.

library Lamport {
    /// Checks `preimages` (one per digest bit) against the key commitment `pkHash`.
    ///
    /// `unrevealed[i]` is the public hash for the bit value that was not signed at position `i`,
    /// which the verifier needs to rebuild the full 512-hash public key.
    function verify(
        bytes32 pkHash,
        bytes32 digest,
        bytes32[256] memory preimages,
        bytes32[256] memory unrevealed
    ) internal pure returns (bool) {
        bytes32[512] memory pk;
        for (uint256 i = 0; i < 256; i++) {
            uint256 bit = (uint256(digest) >> (255 - i)) & 1;
            bytes32 revealed = keccak256(abi.encodePacked(preimages[i]));
            pk[2 * i + bit] = revealed;
            pk[2 * i + 1 - bit] = unrevealed[i];
        }
        return keccak256(abi.encodePacked(pk)) == pkHash;
    }
}

contract LamportKeccak {
    struct Key {
        bytes32[512] sk;
        bytes32[512] pk;
        bytes32 pkHash;
    }

    function keygen(bytes32 seed) internal pure returns (Key memory key) {
        for (uint256 i = 0; i < 512; i++) {
            key.sk[i] = keccak256(abi.encode(seed, i));
            key.pk[i] = keccak256(abi.encodePacked(key.sk[i]));
        }
        key.pkHash = keccak256(abi.encodePacked(key.pk));
    }

    function sign(Key memory key, bytes32 digest)
        internal
        pure
        returns (bytes32[256] memory preimages, bytes32[256] memory unrevealed)
    {
        for (uint256 i = 0; i < 256; i++) {
            uint256 bit = (uint256(digest) >> (255 - i)) & 1;
            preimages[i] = key.sk[2 * i + bit];
            unrevealed[i] = key.pk[2 * i + 1 - bit];
        }
    }

    function roundTrip(bytes32 seed, bytes32 digest) external pure returns (bool) {
        Key memory key = keygen(seed);
        (bytes32[256] memory p, bytes32[256] memory u) = sign(key, digest);
        return Lamport.verify(key.pkHash, digest, p, u);
    }

    function forgedPreimage(bytes32 seed, bytes32 digest, uint256 index)
        external
        pure
        returns (bool)
    {
        Key memory key = keygen(seed);
        (bytes32[256] memory p, bytes32[256] memory u) = sign(key, digest);
        p[index] ^= bytes32(uint256(1));
        return Lamport.verify(key.pkHash, digest, p, u);
    }

    function otherDigest(bytes32 seed, bytes32 digest) external pure returns (bool) {
        Key memory key = keygen(seed);
        (bytes32[256] memory p, bytes32[256] memory u) = sign(key, digest);
        return Lamport.verify(key.pkHash, digest ^ bytes32(uint256(1)), p, u);
    }
}
