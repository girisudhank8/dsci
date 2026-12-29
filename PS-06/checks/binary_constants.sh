#!/bin/bash
# Throwaway: does a crypto constant in a binary show the algorithm is used?
set -u
D=$(mktemp -d); cd "$D"
cat > evp.c <<'E'
#include <openssl/evp.h>
#include <stdio.h>
int main(void){unsigned char o[64];unsigned n;EVP_Digest("abc",3,o,&n,EVP_sha256(),NULL);printf("%u\n",n);return 0;}
E
cat > low.c <<'E'
#include <openssl/sha.h>
#include <stdio.h>
int main(void){unsigned char o[32];SHA256((const unsigned char*)"abc",3,o);printf("%02x\n",o[0]);return 0;}
E
cat > name.c <<'E'
#include <openssl/evp.h>
#include <stdio.h>
int main(int c,char**v){unsigned char o[64];unsigned n;const EVP_MD*m=EVP_get_digestbyname(c>1?v[1]:"sha256");if(!m)return 1;EVP_Digest("abc",3,o,&n,m,NULL);printf("%u\n",n);return 0;}
E
gcc evp.c -o evp_dyn -lcrypto 2>&1 | tail -2
gcc name.c -o name_dyn -lcrypto 2>&1 | tail -2
gcc low.c -o low_dyn -lcrypto 2>&1 | tail -2
gcc -static evp.c -o evp_static -lcrypto -lz -lzstd -ldl -lpthread 2>err.txt || gcc -static evp.c -o evp_static -lcrypto -ldl -lpthread 2>>err.txt || tail -3 err.txt
for f in evp_dyn name_dyn low_dyn evp_static; do [ -f $f ] && strip $f; done
cat > scan.py <<'E'
import sys,os,subprocess,glob
P256=bytes.fromhex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")
C={"AES s-box":[bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")],
"SHA-256 K":[bytes.fromhex("982f8a4291443771cffbc0b5a5dbb5e9"),bytes.fromhex("428a2f9871374491b5c0fbcfe9b5dba5")],
"MD5 T":[bytes.fromhex("78a46ad756b7c7e8db702024eecebdc1")],
"P-256 prime":[P256,P256[::-1]],
"Blowfish P":[bytes.fromhex("886a3f24d308a3852e8a191344737003")]}
def imports(f):
    o=subprocess.run(["readelf","-Ws","--dyn-syms",f],capture_output=True,text=True).stdout
    return sorted({l.split()[7].split("@")[0] for l in o.splitlines() if " UND " in l and len(l.split())>7 and l.split()[7].startswith(("EVP_","SHA","AES_","RSA_","EC","MD5","SSL_"))})
def hits(f):
    b=open(f,"rb").read(); return [k for k,v in C.items() if any(x in b for x in v)]
for f in ("evp_dyn","name_dyn","low_dyn","evp_static"):
    if os.path.exists(f): print(f"{f:11} {os.path.getsize(f)//1024:6} KB constants={hits(f)} imports={imports(f)}")
tot=con=imp=both=0
for f in glob.glob("/usr/bin/*"):
    try:
        if os.path.islink(f) or open(f,"rb").read(4)!=b"\x7fELF": continue
        tot+=1; h=hits(f)
        o=subprocess.run(["readelf","-d",f],capture_output=True,text=True).stdout
        i="libcrypto" in o or "libssl" in o or "libgcrypt" in o or "libgnutls" in o or "libnettle" in o or "libmbedcrypto" in o
        con+=bool(h); imp+=i; both+=bool(h) and i
    except Exception: pass
print(f"/usr/bin ELF files={tot} with any constant={con} linking a crypto library={imp} both={both}")
E
python3 scan.py
echo "runs: $(./evp_static) $(./name_dyn md5) $(./name_dyn sha512)"
cd /; rm -rf "$D"
