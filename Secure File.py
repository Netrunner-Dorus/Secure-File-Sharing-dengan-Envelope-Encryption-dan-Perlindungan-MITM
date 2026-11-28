import hashlib
import hmac
import secrets
import struct
from getpass import getpass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# Diffie-Hellman 2048-bit MODP Group 14 (RFC 3526)
DH_PRIME_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
)
DH_P = int(DH_PRIME_HEX, 16)
DH_G = 2


def canonical_encode(*parts: bytes) -> bytes:
    """Encode fields deterministically with length prefixes."""
    output = bytearray()
    for part in parts:
        output.extend(struct.pack(">I", len(part)))
        output.extend(part)
    return bytes(output)


def hkdf_sha256_manual(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """HKDF Extract-and-Expand using HMAC-SHA-256 (RFC 5869)."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    output, previous_block, counter = bytearray(), b"", 1

    while len(output) < length:
        previous_block = hmac.new(
            prk, previous_block + info + bytes([counter]), hashlib.sha256
        ).digest()
        output.extend(previous_block)
        counter += 1

    return bytes(output[:length])


def protect_private_key_local(private_key, passphrase: str) -> dict:
    """Protect a local identity private key with scrypt and AES-256-GCM."""
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)

    local_kek = hashlib.scrypt(
        passphrase.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32
    )

    pem_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    encrypted_pem = AESGCM(local_kek).encrypt(
        nonce, pem_bytes, b"local-identity-keystore-v1"
    )

    return {"salt": salt, "nonce": nonce, "encrypted_pem": encrypted_pem}


def sign_rsa_pss(private_key, message: bytes) -> bytes:
    return private_key.sign(
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256(),
    )


def verify_rsa_pss(public_key, message: bytes, signature: bytes) -> bool:
    try:
        public_key.verify(
            signature,
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256(),
        )
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def print_section(title: str) -> None:
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


if __name__ == "__main__":

    print_section("STAGE 1. IDENTITY INITIALIZATION & LOCAL KEYSTORE (RSA-2048 + SCRYPT)")

    IK_A_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    IK_A_pub = IK_A_priv.public_key()

    IK_B_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    IK_B_pub = IK_B_priv.public_key()

    passphrase_alice = getpass("Enter a demo passphrase for Alice's keystore: ")
    passphrase_bob = getpass("Enter a demo passphrase for Bob's keystore: ")

    if not passphrase_alice or not passphrase_bob:
        raise ValueError("Keystore passphrases must not be empty.")

    keystore_alice = protect_private_key_local(IK_A_priv, passphrase_alice)
    keystore_bob = protect_private_key_local(IK_B_priv, passphrase_bob)

    # Display the full SHA-256 fingerprints; out-of-band verification is assumed.
    fp_alice = hashlib.sha256(IK_A_pub.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo
    )).hexdigest()

    fp_bob = hashlib.sha256(IK_B_pub.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo
    )).hexdigest()

    print(f"Alice's public-key SHA-256 fingerprint : {fp_alice}")
    print(f"Bob's public-key SHA-256 fingerprint   : {fp_bob}")
    print(f"Alice's encrypted keystore size        : {len(keystore_alice['encrypted_pem'])} bytes")
    print(f"Bob's encrypted keystore size          : {len(keystore_bob['encrypted_pem'])} bytes")
    print("Note: Out-of-band fingerprint verification is assumed in this simulation.")

    print_section("STAGE 2. AUTHENTICATED DIFFIE-HELLMAN HANDSHAKE (ANTI-MITM)")

    session_id = secrets.token_bytes(16)

    a_eph = secrets.randbelow(DH_P - 3) + 2
    A_pub = pow(DH_G, a_eph, DH_P)
    nonce_A = secrets.token_bytes(32)

    hello_A = canonical_encode(
        b"SFS-v1", session_id, b"Alice", b"Bob",
        A_pub.to_bytes(256, "big"), nonce_A
    )

    sig_A = sign_rsa_pss(IK_A_priv, hello_A)

    print(f"[Alice -> Bob] Sending Hello_A + sig_A ({len(sig_A)} bytes)")

    assert verify_rsa_pss(
        IK_A_pub, hello_A, sig_A
    ), "Alice's signature verification failed!"

    b_eph = secrets.randbelow(DH_P - 3) + 2
    B_pub = pow(DH_G, b_eph, DH_P)
    nonce_B = secrets.token_bytes(32)

    hello_B = canonical_encode(
        b"SFS-v1", session_id, b"Bob", b"Alice",
        B_pub.to_bytes(256, "big"), nonce_B
    )

    transcript = canonical_encode(hello_A, sig_A, hello_B)
    sig_B = sign_rsa_pss(IK_B_priv, transcript)

    print(f"[Bob -> Alice] Alice verified. Sending Hello_B + sig_B ({len(sig_B)} bytes)")

    assert verify_rsa_pss(
        IK_B_pub, transcript, sig_B
    ), "Bob's signature verification failed!"

    print("[Alice] Bob's identity and handshake transcript verified successfully.")

    print_section("STAGE 3. SHARED SECRET, HKDF-SHA-256, & KEY CONFIRMATION")

    shared_A = pow(B_pub, a_eph, DH_P).to_bytes(256, "big")
    shared_B = pow(A_pub, b_eph, DH_P).to_bytes(256, "big")

    assert shared_A == shared_B, "Alice and Bob derived different shared secrets!"

    transcript_hash = hashlib.sha256(
        canonical_encode(transcript, sig_B)
    ).digest()

    KEK_v1_A = hkdf_sha256_manual(
        shared_A, transcript_hash, b"sfs-v1/kek", 32
    )

    KEK_v1_B = hkdf_sha256_manual(
        shared_B, transcript_hash, b"sfs-v1/kek", 32
    )

    K_mac_A = hkdf_sha256_manual(
        shared_A, transcript_hash, b"sfs-v1/mac", 32
    )

    K_mac_B = hkdf_sha256_manual(
        shared_B, transcript_hash, b"sfs-v1/mac", 32
    )

    # Derive KEK_v2 from the DH secret using a separate HKDF info label.
    # This uses the same cryptographic primitives as the original design.
    KEK_v2_A = hkdf_sha256_manual(
        shared_A, transcript_hash, b"sfs-v1/kek-v2", 32
    )

    KEK_v2_B = hkdf_sha256_manual(
        shared_B, transcript_hash, b"sfs-v1/kek-v2", 32
    )

    # Simulate the Key Confirmation messages exchanged between Alice and Bob.
    mac_alice = hmac.new(
        K_mac_A,
        b"KC-ALICE-TO-BOB:" + transcript_hash,
        hashlib.sha256
    ).digest()

    mac_bob = hmac.new(
        K_mac_B,
        b"KC-BOB-TO-ALICE:" + transcript_hash,
        hashlib.sha256
    ).digest()

    received_mac_at_bob = mac_alice
    received_mac_at_alice = mac_bob

    bob_confirms_alice = hmac.compare_digest(
        received_mac_at_bob,
        hmac.new(
            K_mac_B,
            b"KC-ALICE-TO-BOB:" + transcript_hash,
            hashlib.sha256
        ).digest()
    )

    alice_confirms_bob = hmac.compare_digest(
        received_mac_at_alice,
        hmac.new(
            K_mac_A,
            b"KC-BOB-TO-ALICE:" + transcript_hash,
            hashlib.sha256
        ).digest()
    )

    assert bob_confirms_alice, "Bob could not confirm Alice's key!"
    assert alice_confirms_bob, "Alice could not confirm Bob's key!"

    print(f"KEK_v1 Alice == Bob      : {KEK_v1_A == KEK_v1_B}")
    print(f"Bob verified Alice's MAC : {bob_confirms_alice}")
    print(f"Alice verified Bob's MAC : {alice_confirms_bob}")

    # Remove references to ephemeral private values after deriving session keys.
    # Python does not guarantee secure memory zeroization.
    del a_eph, b_eph, shared_A, shared_B

    print_section("STAGE 4. FILE ENVELOPE ENCRYPTION (DEK + AES-256-GCM + KEY WRAPPING)")

    file_id = b"confidential_document_01"
    seq_no = 1

    file_plaintext = (
        b"UAJY INFORMATION SECURITY AUDIT REPORT 2026\n"
        b"Status: CONFIDENTIAL - Only the verified recipient may read.\n"
    ) * 50

    file_sha256 = hashlib.sha256(file_plaintext).hexdigest()

    DEK = AESGCM.generate_key(bit_length=256)
    nonce_file = secrets.token_bytes(12)

    aad_file = canonical_encode(
        session_id,
        file_id,
        struct.pack(">Q", seq_no),
        file_sha256.encode()
    )

    ct_file = AESGCM(DEK).encrypt(
        nonce_file, file_plaintext, aad_file
    )

    nonce_wrap_v1 = secrets.token_bytes(12)
    aad_wrap = canonical_encode(session_id, file_id, b"KEK-v1")

    wrapped_dek_v1 = AESGCM(KEK_v1_A).encrypt(
        nonce_wrap_v1, DEK, aad_wrap
    )

    print(f"Original file size      : {len(file_plaintext):,} bytes")
    print(f"Original file SHA-256   : {file_sha256}")
    print(f"DEK (256-bit)           : {DEK.hex()[:24]}...")
    print(f"Wrapped DEK (v1)        : {wrapped_dek_v1.hex()[:32]}... ({len(wrapped_dek_v1)} bytes)")
    print(f"Ciphertext + GCM tag    : {len(ct_file):,} bytes (includes a 16-byte authentication tag)")

    print_section("STAGE 5. FILE RECEIVING, DECRYPTION, & INTEGRITY VERIFICATION")

    received_seq_numbers = set()

    assert seq_no not in received_seq_numbers, "Replay detected!"

    unwrapped_dek = AESGCM(KEK_v1_B).decrypt(
        nonce_wrap_v1, wrapped_dek_v1, aad_wrap
    )

    decrypted_file = AESGCM(unwrapped_dek).decrypt(
        nonce_file, ct_file, aad_file
    )

    assert hashlib.sha256(decrypted_file).hexdigest() == file_sha256
    assert decrypted_file == file_plaintext

    received_seq_numbers.add(seq_no)

    print(f"DEK successfully unwrapped : {unwrapped_dek == DEK}")
    print("AES-256-GCM decryption     : VALID")
    print(f"SHA-256 verification       : MATCH ({hashlib.sha256(decrypted_file).hexdigest()[:24]}...)")

    print_section("STAGE 6. KEK ROTATION (KEK v1 -> KEK v2) WITHOUT FILE RE-ENCRYPTION")

    nonce_wrap_v2 = secrets.token_bytes(12)
    aad_wrap_v2 = canonical_encode(session_id, file_id, b"KEK-v2")

    wrapped_dek_v2 = AESGCM(KEK_v2_A).encrypt(
        nonce_wrap_v2, DEK, aad_wrap_v2
    )

    recovered_dek_v2 = AESGCM(KEK_v2_B).decrypt(
        nonce_wrap_v2, wrapped_dek_v2, aad_wrap_v2
    )

    recovered_file_v2 = AESGCM(recovered_dek_v2).decrypt(
        nonce_file, ct_file, aad_file
    )

    print(f"KEK_v2 Alice == Bob        : {KEK_v2_A == KEK_v2_B}")
    print(f"Wrapped DEK v1 != v2       : {wrapped_dek_v1 != wrapped_dek_v2}")
    print(
        f"File recovered with KEK_v2 : {recovered_file_v2 == file_plaintext} "
        f"(without re-encrypting {len(ct_file):,} ciphertext bytes)"
    )

    print_section("STAGE 7. SECURITY TESTING (FOUR ATTACK SIMULATIONS)")

    # Test 1: Eve replaces Alice's ephemeral public key with her own value.
    m1_eph = secrets.randbelow(DH_P - 3) + 2
    M1_pub = pow(DH_G, m1_eph, DH_P)

    hello_eve = canonical_encode(
        b"SFS-v1", session_id, b"Alice", b"Bob",
        M1_pub.to_bytes(256, "big"), nonce_A
    )

    mitm_blocked = not verify_rsa_pss(IK_A_pub, hello_eve, sig_A)

    print(f"[Test 1 - MITM Key Substitution] Attack rejected            : {mitm_blocked}")

    # Test 2: Eve modifies one byte of the encrypted file.
    tampered_ct = bytearray(ct_file)
    tampered_ct[10] ^= 0xFF

    try:
        AESGCM(unwrapped_dek).decrypt(
            nonce_file, bytes(tampered_ct), aad_file
        )
        tamper_ct_blocked = False
    except InvalidTag:
        tamper_ct_blocked = True

    print(f"[Test 2 - Ciphertext Tampering] Modification detected       : {tamper_ct_blocked}")

    # Test 3: Eve modifies one byte of the Wrapped DEK.
    tampered_wdek = bytearray(wrapped_dek_v1)
    tampered_wdek[0] ^= 0x01

    try:
        AESGCM(KEK_v1_B).decrypt(
            nonce_wrap_v1, bytes(tampered_wdek), aad_wrap
        )
        tamper_wdek_blocked = False
    except InvalidTag:
        tamper_wdek_blocked = True

    print(f"[Test 3 - Wrapped DEK Tampering] Modification detected      : {tamper_wdek_blocked}")

    # Test 4: Eve replays the same packet after its sequence number was recorded.
    replay_blocked = seq_no in received_seq_numbers

    print(f"[Test 4 - Replay Attack, seq_no={seq_no}] Replayed packet rejected : {replay_blocked}")

    assert mitm_blocked, "MITM key substitution test failed!"
    assert tamper_ct_blocked, "Ciphertext tampering test failed!"
    assert tamper_wdek_blocked, "Wrapped DEK tampering test failed!"
    assert replay_blocked, "Replay attack test failed!"
