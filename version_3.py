
    
  
"""Research prototype: online distributed PQ key release, NOT CP-ABE.
Requires OpenSSL >=3.5 CLI and Python cryptography. Run this file for tests.
All roles are simulated in one process; deploy separately with authenticated transport.
"""
import hashlib, json, secrets, subprocess, tempfile, time
from pathlib import Path
from dataclasses import dataclass
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

P = 2**521 - 1
SUITE = 'distributed-release-v3/ML-KEM-768/ML-DSA-65/HKDF-SHA256/AES-256-GCM'

def canon(x):
    return json.dumps(x, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()
def digest(x): return hashlib.sha256(canon(x)).hexdigest()
def require(ok, msg):
    if not ok: raise ValueError(msg)
def run(*args, data=None):
    return subprocess.run(['openssl', *map(str,args)], input=data, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, check=True).stdout

def keypair(alg):
    sk = run('genpkey','-algorithm',alg)
    return sk, run('pkey','-pubout',data=sk)
def sign(sk, obj):
    with tempfile.TemporaryDirectory() as d:
        k=Path(d)/'key'; k.write_bytes(sk); k.chmod(0o600)
        f=Path(d)/'msg'; f.write_bytes(canon(obj))
        return run('pkeyutl','-sign','-rawin','-inkey',k,'-in',f).hex()
def verify(pk,obj,sig):
    with tempfile.TemporaryDirectory() as d:
        k=Path(d)/'key'; k.write_bytes(pk)
        s=Path(d)/'sig'; s.write_bytes(bytes.fromhex(sig))
        f=Path(d)/'msg'; f.write_bytes(canon(obj))
        try: run('pkeyutl','-verify','-rawin','-pubin','-inkey',k,'-sigfile',s,'-in',f)
        except subprocess.CalledProcessError: raise ValueError('Invalid signature') from None

def kem(pk, ct=None):
    with tempfile.TemporaryDirectory() as d:
        k=Path(d)/'key'; k.write_bytes(pk); k.chmod(0o600)
        if ct is None:
            c=Path(d)/'ct'; s=Path(d)/'secret'
            run('pkeyutl','-encap','-pubin','-inkey',k,'-out',c,'-secret',s)
            return s.read_bytes(), c.read_bytes()
        return run('pkeyutl','-decap','-inkey',k,data=ct)
def wrap_key(ss,ctx):
    return HKDF(algorithm=hashes.SHA256(),length=32,salt=None,info=canon([SUITE,'wrap',ctx])).derive(ss)
def seal(pk, raw, ctx):
    ss,ct=kem(pk); n=secrets.token_bytes(12)
    return {'kem':ct.hex(),'nonce':n.hex(),'body':AESGCM(wrap_key(ss,ctx)).encrypt(n,raw,canon(ctx)).hex()}
def unseal(sk, box, ctx):
    ct=bytes.fromhex(box['kem']); n=bytes.fromhex(box['nonce'])
    require(len(ct)==1088 and len(n)==12,'Invalid envelope')
    return AESGCM(wrap_key(kem(sk,ct),ctx)).decrypt(n,bytes.fromhex(box['body']),canon(ctx))

# A policy is a leaf [authority, attribute] or {'k': threshold, 'of': children}.
def leaves(tree,path='r'):
    if isinstance(tree,list):
        require(len(tree)==2 and all(isinstance(x,str) and 0<len(x)<=128 for x in tree),'Bad leaf')
        return {path:tuple(tree)}
    require(isinstance(tree,dict) and set(tree)=={'k','of'},'Bad policy')
    cs=tree['of']; k=tree['k']
    require(isinstance(cs,list) and type(k)==int and 1<=k<=len(cs)<=32 and len(path)<64,'Bad threshold')
    out={}
    for i,c in enumerate(cs,1): out.update(leaves(c,f'{path}.{i}'))
    return out

def split(tree, secret, path='r'):
    if isinstance(tree,list): return {path:secret}
    coeff=[secret]+[secrets.randbelow(P) for _ in range(tree['k']-1)]
    out={}
    for i,c in enumerate(tree['of'],1):
        out.update(split(c,sum(a*pow(i,j,P) for j,a in enumerate(coeff))%P,f'{path}.{i}'))
    return out

def recover(tree, shares, path='r'):
    if isinstance(tree,list): return shares.get(path)
    pts=[]
    for i,c in enumerate(tree['of'],1):
        v=recover(c,shares,f'{path}.{i}')
        if v is not None: pts.append((i,v))
    if len(pts)<tree['k']: return None
    pts=pts[:tree['k']]; s=0
    for x,y in pts:
        w=1
        for z,_ in pts:
            if z!=x: w=w*(-z)*pow(x-z,-1,P)%P
        s=(s+y*w)%P
    return s

@dataclass
class User:
    uid:str
    def __post_init__(self):

