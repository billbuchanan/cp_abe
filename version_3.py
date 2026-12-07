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
        self.ks,self.kp=keypair('ML-KEM-768'); self.ss,self.sp=keypair('ML-DSA-65')
    def request(self, manifest):
        r={'message':digest(manifest),'user':self.uid,'nonce':secrets.token_hex(16),'expires':int(time.time())+60,
           'key':hashlib.sha256(self.kp).hexdigest()}
        return r,sign(self.ss,r)

class Authority:
    def __init__(self,name):
        self.name=name; self.ks,self.kp=keypair('ML-KEM-768'); self.ss,self.sp=keypair('ML-DSA-65'); self.attrs={}
    def grant(self,uid,attr): self.attrs.setdefault(uid,set()).add(attr)
    def revoke(self,uid,attr): self.attrs.get(uid,set()).discard(attr)
    def eligible(self,uid,attr): return attr in self.attrs.get(uid,set())
    def approve(self,manifest,msig,request,rsig,trust):
        check(manifest,msig,request,rsig,trust)
        ids=[p for p,(a,b) in leaves(manifest['policy']).items() if a==self.name and self.eligible(request['user'],b)]
        body={'kind':'approval','request':digest(request),'authority':self.name,'leaves':ids}
        return body,sign(self.ss,body)
    def release(self,m,msig,r,rsig,approvals,trust):
        check(m,msig,r,rsig,trust)
        allowed=check_approvals(m,r,approvals,trust)
        require(recover(m['policy'],{p:1 for p in allowed}) is not None,'Complete same-user policy not approved')
        result=[]
        for p,(a,b) in leaves(m['policy']).items():
            if a!=self.name or p not in allowed or not self.eligible(r['user'],b): continue
            raw=unseal(self.ks,m['shares'][p],[SUITE,'authority',m['header'],p])
            ctx=[SUITE,'release',digest(r),p,self.name]
            body={'kind':'release','request':digest(r),'authority':self.name,'leaf':p,
                  'box':seal(trust['users'][r['user']][0],raw,ctx)}
            result.append((body,sign(self.ss,body)))
        return result

def check(m,msig,r,rsig,trust):
    require(m['header']['suite']==SUITE,'Wrong suite'); verify(trust['sender'],m,msig)
    require(r['message']==digest(m) and time.time()<=r['expires']<=time.time()+60,'Invalid request context or expiry')
    kp,sp=trust['users'][r['user']]; require(r['key']==hashlib.sha256(kp).hexdigest(),'Wrong user key')
    verify(sp,r,rsig)

def check_approvals(m,r,approvals,trust):
    ls=leaves(m['policy']); allowed=set(); seen=set()
    for body,sig in approvals:
        a=body['authority']; require(a not in seen,'Duplicate authority'); seen.add(a)
        verify(trust['authorities'][a][1],body,sig)
        require(body['kind']=='approval' and body['request']==digest(r),'Wrong approval context')
        for p in body['leaves']:
            require(p in ls and ls[p][0]==a,'Authority scope violation'); allowed.add(p)
    return allowed

def encrypt(message,policy,sender_sk,trust):
    ls=leaves(policy); require(len(ls)<=64,'Too many leaves')
    require(len(set(ls.values()))==len(ls),'Duplicate attribute leaves')
    secret=secrets.token_bytes(32); header={'suite':SUITE,'id':secrets.token_hex(16),'policy_hash':digest(policy)}
    n=secrets.token_bytes(12); body=AESGCM(secret).encrypt(n,message,canon(header))
    shares={p:seal(trust['authorities'][ls[p][0]][0],v.to_bytes(66,'big'),[SUITE,'authority',header,p])
            for p,v in split(policy,int.from_bytes(secret,'big')).items()}
    m={'header':header,'policy':policy,'nonce':n.hex(),'payload':body.hex(),'shares':shares}
    return m,sign(sender_sk,m)

def decrypt(m,msig,r,rsig,responses,user,trust):
    check(m,msig,r,rsig,trust); require(r['user']==user.uid,'Wrong user')
    ls=leaves(m['policy']); shares={}
    for body,sig in responses:
        a=body['authority']; p=body['leaf']; verify(trust['authorities'][a][1],body,sig)
        require(body['kind']=='release' and body['request']==digest(r) and p in ls and ls[p][0]==a and p not in shares,'Wrong release context')
        raw=unseal(user.ks,body['box'],[SUITE,'release',digest(r),p,a]); v=int.from_bytes(raw,'big')
        require(len(raw)==66 and v<P,'Invalid share'); shares[p]=v
    s=recover(m['policy'],shares); require(s is not None and s<2**256,'Insufficient or invalid shares')
    return AESGCM(s.to_bytes(32,'big')).decrypt(bytes.fromhex(m['nonce']),bytes.fromhex(m['payload']),canon(m['header']))

def demo():
    a,b,c=[Authority(x) for x in ['University','Company','Regulator']]; auth=[a,b,c]
    alice,bob,dave,eve=[User(x) for x in ['Alice','Bob','Dave','Eve']]
    sk,pk=keypair('ML-DSA-65')
    trust={'sender':pk,'users':{u.uid:(u.kp,u.sp) for u in [alice,bob,dave,eve]},'authorities':{x.name:(x.kp,x.sp) for x in auth}}
    a.grant('Alice','Researcher'); b.grant('Bob','Finance'); a.grant('Dave','Researcher'); b.grant('Dave','Finance')
    a.grant('Eve','Researcher'); c.grant('Eve','Approved')
    policy={'k':2,'of':[['University','Researcher'],{'k':1,'of':[['Company','Finance'],['Regulator','Approved']]}]}
    m,s=encrypt(b'Hello distributed PQ access',policy,sk,trust)
    def approvals(u):
        r,rs=u.request(m); return r,rs,[x.approve(m,s,r,rs,trust) for x in auth]
    def release(r,rs,ap): return [v for x in auth for v in x.release(m,s,r,rs,ap,trust)]
    def reject(label,fn):
        try: fn()
        except ValueError: print('PASS:',label)
        else: raise AssertionError(label)
    for u in [dave,eve]:
        r,rs,ap=approvals(u); responses=release(r,rs,ap)
        assert decrypt(m,s,r,rs,responses,u,trust)==b'Hello distributed PQ access'
        print('PASS: authorised',u.uid)
    ar,ars,aa=approvals(alice); br,brs,ba=approvals(bob)
    reject('Alice denied',lambda:release(ar,ars,aa)); reject('Bob denied',lambda:release(br,brs,ba))
    reject('cross-user approval pooling',lambda:release(ar,ars,[aa[0],ba[1]]))
    r,rs,ap=approvals(dave); old=release(r,rs,ap)
    b.revoke('Dave','Finance')
    r2,rs2,ap2=approvals(dave); reject('revocation blocks fresh release',lambda:release(r2,rs2,ap2))
    reject('old approvals cannot authorise new request',lambda:release(r2,rs2,ap))
    assert decrypt(m,s,r,rs,old,dave,trust)==b'Hello distributed PQ access'
    print('PASS: already released shares remain usable (expected limitation)')
    import copy
    bad=copy.deepcopy(m); bad['payload']='00'+bad['payload'][2:]
    if bad==m: bad['payload']='01'+bad['payload'][2:]
    reject('manifest tampering',lambda:a.approve(bad,s,r,rs,trust))
    print('All tests passed.')

if __name__=='__main__': demo()
