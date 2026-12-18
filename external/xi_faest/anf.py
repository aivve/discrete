def chi(a):  # 5-bit row, bit i = a_i
    return [a[i] ^ ((a[(i+1)%5]^1) & a[(i+2)%5]) for i in range(5)]
inv = {}
for x in range(32):
    a=[(x>>i)&1 for i in range(5)]
    y=chi(a); yi=sum(b<<i for i,b in enumerate(y))
    inv[yi]=x
assert len(inv)==32
# ANF of output bit 0 of chi^{-1} as function of y bits
f=[(inv[y]>>0)&1 for y in range(32)]
anf=f[:]
for i in range(5):
    for m in range(32):
        if m>>i&1: anf[m]^=anf[m^(1<<i)]
mons=[m for m in range(32) if anf[m]]
print([[i for i in range(5) if m>>i&1] for m in mons])
# check candidate formula a0 = b0 ^ (~b1)&(b2 ^ (~b3)&b4)
ok=all(((inv[y]>>0)&1)==((y&1)^((((y>>1)&1)^1)&(((y>>2)&1)^((((y>>3)&1)^1)&((y>>4)&1))))) for y in range(32))
print("formula ok", ok)
