"""Etapes 4-5 - teste chaque chaine candidate sur doc_1.txt.blackledger.
Cles essayees : chaine brute (16/24/32 o), completee/tronquee a 32 o, decodee hex/base64, SHA-256, MD5, SHA-1[:16], SHA-512[:32].
Chiffrements : AES-GCM et ChaCha20-Poly1305 ; dispositions nonce|donnees|tag et nonce|tag|donnees.
Succes = tag d'authentification valide. Le script ne contient aucune valeur attendue."""
import gzip,hashlib,base64,binascii,datetime,json
from multiprocessing import Pool
from cryptography.hazmat.primitives.ciphers.aead import AESGCM,ChaCha20Poly1305
B='D:/BlackLedger/Analysis/Memory/KeyRecovery/'
ct=open('D:/BlackLedger/Analysis/Crypto/Samples/doc_1.txt.blackledger','rb').read()
N=ct[:12];L={'nonce|donnees|tag':ct[12:],'nonce|tag|donnees':ct[28:]+ct[12:28]}
def keys(c):
    if len(c) in(16,24,32):yield 'brute',c
    if len(c)!=32:yield 'ajustee 32 o',c[:32].ljust(32,b'\0')
    yield 'SHA-256',hashlib.sha256(c).digest()
    yield 'MD5',hashlib.md5(c).digest()
    yield 'SHA-1[:16]',hashlib.sha1(c).digest()[:16]
    yield 'SHA-512[:32]',hashlib.sha512(c).digest()[:32]
    for n,f in(('hex',binascii.unhexlify),('base64',lambda x:base64.b64decode(x,validate=True))):
        try:k=f(c)
        except Exception:continue
        if len(k) in(16,24,32):yield n,k
def work(cs):
    out=[];t=0
    for c in cs:
        for d,k in keys(c):
            for a,C in(('AES-GCM',AESGCM),('ChaCha20-Poly1305',ChaCha20Poly1305)):
                if C is ChaCha20Poly1305 and len(k)!=32:continue
                x=C(k)
                for l,b in L.items():
                    t+=1
                    try:p=x.decrypt(N,b,None)
                    except Exception:continue
                    out.append(dict(chaine=c.decode(),derivation=d,algo=a+(f'-{len(k)*8}' if C is AESGCM else ''),disposition=l,cle=k.hex(),clair=p.decode('utf-8-sig','replace').strip()))
    return t,out
if __name__=='__main__':
    now=lambda:datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')
    print('DEBUT_UTC',now());cs=gzip.open(B+'candidates.txt.gz').read().split(b'\n');T=0;H=[]
    with Pool(12) as p:
        for t,o in p.imap_unordered(work,[cs[i:i+2000] for i in range(0,len(cs),2000)]):T+=t;H+=o
    print(len(cs),'candidates,',T,'essais,',len(H),'succes')
    for h in H:print(json.dumps(h,ensure_ascii=False,indent=1))
    json.dump(H,open(B+'resultat_cle.json','w',encoding='utf-8'),ensure_ascii=False,indent=1);print('FIN_UTC',now())
