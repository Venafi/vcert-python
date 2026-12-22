#!/usr/bin/env python3
#
# Copyright Venafi, Inc. and CyberArk Software Ltd. ("CyberArk")
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#  http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
import base64
import binascii
import collections
import io
import re
import zipfile

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from nacl.public import PublicKey, SealedBox

from .common import CHAIN_OPTION_FIRST, CHAIN_OPTION_LAST
from .errors import EdgeEncryptionKeyError

# Algorithms of the VSatellite edge encryption keys returned by GET v1/edgeencryptionkeys/{dekHash}.
EDGE_KEY_ALGORITHM_ED25519 = "ED25519"
EDGE_KEY_ALGORITHM_VSAT_HPKE = "VSAT_HPKE"

ED25519_EDGE_KEY_SIZE = 32  # X25519 public key used with a NaCl sealed box
P384_EDGE_KEY_SIZE = 97  # uncompressed P-384 point: 0x04 || X || Y


class AppDetails:
    def __init__(self, app_id=None, cit_map=None, company_id=None, name=None, description=None,
                 owner_ids_and_types=None, fq_dns=None, internal_fq_dns=None, external_ip_ranges=None,
                 internal_ip_ranges=None, internal_ports=None, fully_qualified_domain_names=None, ip_ranges=None,
                 ports=None):
        """
        :param str app_id:
        :param dict cit_map:
        """
        self.app_id = app_id
        self.cit_alias_id_map = cit_map
        self.company_id = company_id
        self.name = name
        self.description = description
        self.owner_ids_and_types = owner_ids_and_types
        self.fq_dns = fq_dns
        self.internal_fq_dns = internal_fq_dns
        self.external_ip_ranges = external_ip_ranges
        self.internal_ip_ranges = internal_ip_ranges
        self.internal_ports = internal_ports
        self.fully_qualified_domain_names = fully_qualified_domain_names
        self.ip_ranges = ip_ranges
        self.ports = ports


class OwnerIdsAndTypes:
    def __init__(self, owner_type=None, owner_id=None):
        """
        :param owner_type:
        :param owner_id:
        """
        self.owner_type = owner_type
        self.owner_id = owner_id


class RecommendedSettings:
    def __init__(self, subject_o_value=None, subject_ou_value=None, subject_l_value=None, subject_st_value=None,
                 subject_c_value=None, key_type=None, key_reuse=None):
        """
        :param str subject_o_value:
        :param str subject_ou_value:
        :param str subject_l_value:
        :param str subject_st_value:
        :param str subject_c_value:
        :param KeyType key_type:
        :param bool key_reuse:
        """
        self.subjectOValue = subject_o_value
        self.subjectOUValue = subject_ou_value
        self.subjectLValue = subject_l_value
        self.subjectSTValue = subject_st_value
        self.subjectCValue = subject_c_value
        self.keyType = key_type
        self.keyReuse = key_reuse


class EdgeEncryptionKey:
    def __init__(self, data):
        """
        The edge encryption key of a VSatellite, as returned by GET v1/edgeencryptionkeys/{dekHash}.
        The key is kept as received; it is decoded and checked by encrypt_for_edge_key().

        :param dict data:
        """
        self.key = data.get('key')  # type: str
        self.key_algorithm = data.get('keyAlgorithm')  # type: str
        self.company_id = data.get('companyId')  # type: str


def encrypt_for_edge_key(plaintext, edge_key):
    """
    Encrypts plaintext, for example the key passphrase of a service generated private key, so that only
    the VSatellite that owns the edge encryption key can decrypt it. Returns the base64 value the
    platform expects as encryptedPrivateKeyPassphrase.

    - ED25519 (or no algorithm, from older responses): NaCl sealed box with the 32-byte key.
    - VSAT_HPKE: HPKE (RFC 9180, base mode) with DHKEM(P-384, HKDF-SHA384), HKDF-SHA512 and AES-256-GCM,
      using the company ID as both info and additional data; the result is enc || ciphertext.

    :param bytes plaintext:
    :param EdgeEncryptionKey edge_key:
    :rtype: str
    :raises EdgeEncryptionKeyError: if the key can't be used. Nothing has been sent at that point.
    """
    raw_key = _decode_edge_key(edge_key.key)
    algorithm = edge_key.key_algorithm or ""
    if algorithm in (EDGE_KEY_ALGORITHM_ED25519, ""):
        sealed = _seal_ed25519(raw_key, plaintext)
    elif algorithm == EDGE_KEY_ALGORITHM_VSAT_HPKE:
        sealed = _seal_vsat_hpke(raw_key, edge_key.company_id, plaintext)
    else:
        raise EdgeEncryptionKeyError(f"unsupported VSatellite encryption key algorithm {algorithm!r}")
    return base64.b64encode(sealed).decode('utf-8')


def _decode_edge_key(key_b64):
    """
    :param str key_b64:
    :rtype: bytes
    """
    try:
        # A missing or empty key decodes to 0 bytes, which then fails the size check of its algorithm.
        return base64.b64decode(key_b64 or "", validate=True)
    except (binascii.Error, TypeError, ValueError) as e:
        raise EdgeEncryptionKeyError(f"failed to decode the VSatellite encryption key: {e}") from e


def _check_edge_key_size(raw_key, algorithm, expected_size):
    if len(raw_key) != expected_size:
        raise EdgeEncryptionKeyError(f"VSatellite encryption key has {len(raw_key)} bytes, "
                                     f"{algorithm} needs {expected_size}")


def _seal_ed25519(raw_key, plaintext):
    _check_edge_key_size(raw_key, EDGE_KEY_ALGORITHM_ED25519, ED25519_EDGE_KEY_SIZE)
    return bytes(SealedBox(PublicKey(raw_key)).encrypt(plaintext))


def _seal_vsat_hpke(raw_key, company_id, plaintext):
    _check_edge_key_size(raw_key, EDGE_KEY_ALGORITHM_VSAT_HPKE, P384_EDGE_KEY_SIZE)
    if not company_id:
        raise EdgeEncryptionKeyError(f"VSatellite encryption key has no company ID, "
                                     f"which {EDGE_KEY_ALGORITHM_VSAT_HPKE} needs")
    try:
        public_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), raw_key)
    except ValueError as e:
        raise EdgeEncryptionKeyError(f"invalid {EDGE_KEY_ALGORITHM_VSAT_HPKE} VSatellite encryption key: {e}") \
            from e
    info = company_id.encode('utf-8')
    enc, ciphertext = _hpke_base_seal(_HPKE_P384_SHA512_AES256GCM, public_key, info, info, plaintext)
    return enc + ciphertext


# -- HPKE (RFC 9180) base-mode sender ----------------------------------------------------------------
#
# Written on public cryptography primitives so that it works with every cryptography version vcert
# supports. Only _HPKE_P384_SHA512_AES256GCM is used by the SDK; the code is parameterised by suite so
# the tests can check it against the official RFC 9180 test vectors of the P-256 and P-521 suites.

_HpkeSuite = collections.namedtuple('_HpkeSuite', [
    'kem_id',  # DHKEM identifier
    'curve',  # cryptography elliptic curve class of the DHKEM
    'kem_hash',  # hash of the DHKEM's own HKDF
    'kem_secret_length',  # Nsecret
    'kdf_id',
    'kdf_hash',  # hash of the key schedule's HKDF
    'aead_id',
    'key_length',  # Nk
    'nonce_length',  # Nn
])

_HPKE_P384_SHA512_AES256GCM = _HpkeSuite(kem_id=0x0011, curve=ec.SECP384R1, kem_hash=hashes.SHA384,
                                         kem_secret_length=48, kdf_id=0x0003, kdf_hash=hashes.SHA512,
                                         aead_id=0x0002, key_length=32, nonce_length=12)

_HPKE_MODE_BASE = 0x00


def _i2osp(value, length):
    return value.to_bytes(length, 'big')


def _hpke_labeled_extract(hash_cls, suite_id, salt, label, ikm):
    # HKDF-Extract(salt, IKM) is HMAC-Hash(salt, IKM); an empty salt is an HMAC key of zero length.
    h = hmac.HMAC(salt, hash_cls())
    h.update(b"HPKE-v1" + suite_id + label + ikm)
    return h.finalize()


def _hpke_labeled_expand(hash_cls, suite_id, prk, label, info, length):
    labeled_info = _i2osp(length, 2) + b"HPKE-v1" + suite_id + label + info
    return HKDFExpand(algorithm=hash_cls(), length=length, info=labeled_info).derive(prk)


def _hpke_encap(suite, recipient_public_key, ephemeral_private_key):
    """DHKEM Encap: returns (shared_secret, enc)."""
    kem_suite_id = b"KEM" + _i2osp(suite.kem_id, 2)
    dh = ephemeral_private_key.exchange(ec.ECDH(), recipient_public_key)
    enc = ephemeral_private_key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    pk_rm = recipient_public_key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    eae_prk = _hpke_labeled_extract(suite.kem_hash, kem_suite_id, b"", b"eae_prk", dh)
    shared_secret = _hpke_labeled_expand(suite.kem_hash, kem_suite_id, eae_prk, b"shared_secret", enc + pk_rm,
                                         suite.kem_secret_length)
    return shared_secret, enc


def _hpke_key_schedule(suite, shared_secret, info):
    """KeySchedule for the base mode (empty PSK and PSK ID): returns (key, base_nonce)."""
    suite_id = b"HPKE" + _i2osp(suite.kem_id, 2) + _i2osp(suite.kdf_id, 2) + _i2osp(suite.aead_id, 2)
    psk_id_hash = _hpke_labeled_extract(suite.kdf_hash, suite_id, b"", b"psk_id_hash", b"")
    info_hash = _hpke_labeled_extract(suite.kdf_hash, suite_id, b"", b"info_hash", info)
    context = _i2osp(_HPKE_MODE_BASE, 1) + psk_id_hash + info_hash
    secret = _hpke_labeled_extract(suite.kdf_hash, suite_id, shared_secret, b"secret", b"")
    key = _hpke_labeled_expand(suite.kdf_hash, suite_id, secret, b"key", context, suite.key_length)
    base_nonce = _hpke_labeled_expand(suite.kdf_hash, suite_id, secret, b"base_nonce", context,
                                      suite.nonce_length)
    return key, base_nonce


def _hpke_base_seal(suite, recipient_public_key, info, aad, plaintext, ephemeral_private_key=None):
    """
    HPKE single-shot seal in base mode (RFC 9180 sections 4.1, 5.1 and 5.2), for an AES-GCM suite.

    :param _HpkeSuite suite:
    :param ec.EllipticCurvePublicKey recipient_public_key:
    :param bytes info:
    :param bytes aad:
    :param bytes plaintext:
    :param ec.EllipticCurvePrivateKey ephemeral_private_key: only for reproducing test vectors; a fresh key
        is generated when it is None, which is always the case in the SDK.
    :return: (enc, ciphertext)
    :rtype: tuple[bytes, bytes]
    """
    if ephemeral_private_key is None:
        ephemeral_private_key = ec.generate_private_key(suite.curve())
    shared_secret, enc = _hpke_encap(suite, recipient_public_key, ephemeral_private_key)
    key, base_nonce = _hpke_key_schedule(suite, shared_secret, info)
    # The first message of the context has sequence number 0, so its nonce is base_nonce itself.
    ciphertext = AESGCM(key).encrypt(base_nonce, plaintext, aad)
    return enc, ciphertext


def zip_to_pem(data, chain_option):
    """

    :param data:
    :param str chain_option:
    :rtype: tuple[str, list, str]
    """
    zip_data = zipfile.ZipFile(io.BytesIO(data))
    private_key = None
    chain = []
    certificate = None
    for info in zip_data.infolist():
        if info.filename.endswith('.key'):
            f = zip_data.open(info)
            private_key = f.read().decode('utf-8').strip()
            f.close()
        elif info.filename.endswith('_root-first.pem'):
            f = zip_data.open(info)
            certs = f.read().decode('utf-8').strip().split('\n\n')
            f.close()
            for i in range(len(certs)):
                if i < len(certs) - 1:
                    if chain_option == CHAIN_OPTION_FIRST:
                        chain.append(certs[i])
                    elif chain_option == CHAIN_OPTION_LAST:
                        chain.insert(0, certs[i])
                    else:
                        continue
                else:
                    certificate = certs[i]
    return certificate, chain, private_key


def value_matches_regex(value, pattern_list):
    """

    :param str value:
    :param list[str] pattern_list:
    :rtype: bool
    """
    return any((re.match(pattern, value) is not None) for pattern in pattern_list)
