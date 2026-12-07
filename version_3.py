
    
  
"""Research prototype: online distributed PQ key release, NOT CP-ABE.
Requires Python 3.10+, cryptography, and OpenSSL 3.5+ CLI on PATH.
All endpoints run in one process for demonstration; trust anchors are pinned.
"""
import hashlib
import json
import os
import secrets
import subprocess
import tempfile
import time
from pathlib import Path
from dataclasses import dataclass
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FORMAT = 'distributed-pq-release-v3'
P = 2**521 - 1  # prime field; 66-byte share encoding


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()


def digest(obj):
    return hashlib.sha256(canon(obj)).hexdigest()


def run(*args):
    return subprocess.run(['openssl', *map(str, args)], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def keypair(algorithm):
    priv = run('genpkey', '-algorithm', algorithm)
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / 'key.pem'; p.write_bytes(priv); p.chmod(0o600)
        pub = run('pkey', '-in', p, '-pubout')
    return priv, pub


def sign(priv, obj):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d); (p/'key').write_bytes(priv); (p/'key').chmod(0o600)
        (p/'msg').write_bytes(canon(obj))
        return run('pkeyutl', '-sign', '-rawin', '-inkey', p/'key', '-in', p/'msg').hex()


def verify(pub, obj, signature):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d); (p/'key').write_bytes(pub); (p/'msg').write_bytes(canon(obj))
        (p/'sig').write_bytes(bytes.fromhex(signature))
        try:
            run('pkeyutl', '-verify', '-rawin', '-pubin', '-inkey', p/'key', '-in', p/'msg', '-sigfile', p/'sig')
        except subprocess.CalledProcessError as e:
            raise PermissionError('Signature verification failed') from e


def signed(priv, body):
    return {'body': body, 'signature': sign(priv, body)}


def checked(pub, packet):
    verify(pub, packet['body'], packet['signature'])
    return packet['body']


def kem(pub, priv=None, ct=None):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d)
        (p/'key').write_bytes(pub if priv is None else priv); (p/'key').chmod(0o600)
        if priv is None:
            run('pkeyutl', '-encap', '-pubin', '-inkey', p/'key', '-out', p/'ct', '-secret', p/'ss')
            return (p/'ss').read_bytes(), (p/'ct').read_bytes()
        if len(ct) != 1088:
            raise ValueError('Invalid ML-KEM-768 ciphertext length')
        (p/'ct').write_bytes(ct)
        run('pkeyutl', '-decap', '-inkey', p/'key', '-in', p/'ct', '-secret', p/'ss')
        return (p/'ss').read_bytes()


def derive(ss, aad):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b'dpq-wrap-v3\x00'+aad).derive(ss)


def seal(pub, plaintext, context):
    aad = canon(context); ss, ct = kem(pub); nonce = os.urandom(12)
    return {'kem': ct.hex(), 'nonce': nonce.hex(),
            'data': AESGCM(derive(ss, aad)).encrypt(nonce, plaintext, aad).hex()}


def unseal(priv, packet, context):
    aad = canon(context); ss = kem(None, priv, bytes.fromhex(packet['kem']))
    nonce = bytes.fromhex(packet['nonce'])
    if len(nonce) != 12: raise ValueError('Bad nonce')
    return AESGCM(derive(ss, aad)).decrypt(nonce, bytes.fromhex(packet['data']), aad)


@dataclass(frozen=True)
class Identity:
    name: str
    kem_pub: bytes
    sig_pub: bytes

    @property
    def fingerprint(self):
        return digest([self.name, self.kem_pub.hex(), self.sig_pub.hex()])


class User:
    def __init__(self, name):
        self.kem_priv, kp = keypair('ML-KEM-768')
        self.sig_priv, sp = keypair('ML-DSA-65')
        self.identity = Identity(name, kp, sp)


class Authority:
    def __init__(self, name):
        self.name = name
        self.kem_priv, self.kem_pub = keypair('ML-KEM-768')
        self.sig_priv, self.sig_pub = keypair('ML-DSA-65')
        self.grants = {}  # fingerprint -> set of attributes; local private state in real deployment

    def grant(self, identity, *attrs):
        self.grants.setdefault(identity.fingerprint, set()).update(attrs)

    def revoke(self, identity, attr):
        self.grants.get(identity.fingerprint, set()).discard(attr)

    def attest(self, request, identity, manifest_hash):
        req = check_request(request, identity, manifest_hash)
        return signed(self.sig_priv, {'kind': 'entitlements', 'authority': self.name,
            'request': digest(req), 'subject': identity.fingerprint,
            'attributes': sorted(self.grants.get(identity.fingerprint, set())),
            'expires': int(time.time()) + 30})

    def release(self, manifest, sender_pub, request, identity, attestations, anchors):
        body = verify_manifest(manifest, sender_pub, anchors)
        mh = digest(manifest); req = check_request(request, identity, mh)
        # Every releasing authority independently verifies the ENTIRE policy.
        # No central eligibility controller and no partial release to ineligible users.
        attrs = verify_attestations(attestations, anchors, req, identity)
        if not satisfied(body['policy'], attrs):
            raise PermissionError('Complete policy not satisfied')
        leaves = leaf_map(body['policy'])
        # Check own live entitlements again, rather than trusting cached local attestation.
        if self.name not in leaves or not set(leaves[self.name]).issubset(self.grants.get(identity.fingerprint, set())):
            raise PermissionError('Local entitlement absent or revoked')
        share = unseal(self.kem_priv, body['shares'][self.name], share_context(body['header'], self.name))
        ctx = ['release', mh, digest(req), identity.fingerprint, self.name]
        return signed(self.sig_priv, {'kind': 'release', 'authority': self.name,
            'request': digest(req), 'manifest': mh, 'subject': identity.fingerprint,
            'envelope': seal(identity.kem_pub, share, ctx)})


def check_request(packet, identity, mh):
    req = checked(identity.sig_pub, packet)
    now = int(time.time())

